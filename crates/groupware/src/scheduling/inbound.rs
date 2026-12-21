/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    SizeWriter,
    calendar::{MAX_USER_ALERTS, alerts::SnoozeAlarm},
    scheduling::{
        Attendee, InstanceId, ItipError, ItipMessage, ItipSnapshot, ItipSnapshots, RecurrenceId,
        busy_status::{adopt_if_accepted, cdo_status_names, new_instance_entries},
        organizer::organizer_request_full,
        recipient::{RecipientPolicy, itip_messages_per_recipient, series::Series},
    },
};
use ahash::AHashSet;
use calcard::{
    common::PartialDateTime,
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarMethod,
        ICalendarParameter, ICalendarParameterName, ICalendarParticipationStatus,
        ICalendarProperty, ICalendarStatus, ICalendarValue, Uri,
    },
};
use std::{cell::LazyCell, collections::hash_map::Entry};

#[derive(Debug)]
pub enum MergeAction {
    AddEntries {
        component_id: u16,
        entries: Vec<ICalendarEntry>,
    },
    RemoveEntries {
        component_id: u16,
        entries: AHashSet<ICalendarProperty>,
    },
    AddParameters {
        component_id: u16,
        entry_id: u16,
        parameters: Vec<ICalendarParameter>,
    },
    RemoveParameters {
        component_id: u16,
        entry_id: u16,
        parameters: Vec<ICalendarParameterName>,
    },
    AddComponent {
        components: Vec<ICalendarComponent>,
    },
    RemoveComponent {
        component_id: u16,
    },
}

enum EntryChange {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninvitedReply {
    Merge,
    Refuse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplyKind {
    Reply(UninvitedReply),
    Counter,
}

impl ReplyKind {
    fn method(self) -> &'static ICalendarMethod {
        match self {
            ReplyKind::Reply(_) => &ICalendarMethod::Reply,
            ReplyKind::Counter => &ICalendarMethod::Counter,
        }
    }

    fn is_full(self) -> bool {
        matches!(self, ReplyKind::Reply(_))
    }

    fn changes_part_stat(self, stored: &Attendee<'_>, reply: &Attendee<'_>) -> bool {
        stored.part_stat != reply.part_stat && (self.is_full() || reply.part_stat.is_some())
    }
}

struct CopyBudget(usize);

impl CopyBudget {
    fn take(&mut self, size: usize) -> Result<(), ItipError> {
        self.0 = self.0.checked_sub(size).ok_or(ItipError::EventTooLarge)?;
        Ok(())
    }

    fn component(&mut self, components: Vec<ICalendarComponent>) -> Result<MergeAction, ItipError> {
        self.take(components.iter().map(SizeWriter::ical_component).sum())?;
        Ok(MergeAction::AddComponent { components })
    }

    fn change(&mut self, change: EntryChange) -> Result<EntryChange, ItipError> {
        self.take(match &change {
            EntryChange::Parameters { add, .. } => add.iter().map(SizeWriter::ical_parameter).sum(),
            EntryChange::Entries { add, .. } => SizeWriter::ical_entries(add),
        })?;
        Ok(change)
    }
}

pub enum MergeResult {
    Actions(Vec<MergeAction>),
    Message(ItipMessage<ICalendar>),
    None,
}

pub fn itip_process_message(
    ical: &ICalendar,
    snapshots: ItipSnapshots<'_>,
    itip: &ICalendar,
    mut itip_snapshots: ItipSnapshots<'_>,
    sender: String,
    policy: RecipientPolicy,
    uninvited: UninvitedReply,
) -> Result<MergeResult, ItipError> {
    if snapshots.organizer.email != itip_snapshots.organizer.email {
        return Err(ItipError::OrganizerMismatch);
    }

    let method = itip_method(itip)?;
    let mut merge_actions = Vec::new();
    let mut budget = CopyBudget(policy.max_ical_size);
    let stored_main = snapshots.main_instance().map(|main| main.comp);
    let series = LazyCell::new(|| Series::new(ical, stored_main, policy.max_instances));

    if snapshots.organizer.email.is_local {
        // Handle attendee updates
        if snapshots.organizer.email.email == sender {
            return Err(ItipError::OrganizerIsLocalAddress);
        }
        match method {
            ICalendarMethod::Reply => {
                handle_reply(
                    &series,
                    &snapshots,
                    &mut itip_snapshots,
                    &sender,
                    ReplyKind::Reply(uninvited),
                    &mut merge_actions,
                    &mut budget,
                )?;
            }
            ICalendarMethod::Counter => {
                handle_reply(
                    &series,
                    &snapshots,
                    &mut itip_snapshots,
                    &sender,
                    ReplyKind::Counter,
                    &mut merge_actions,
                    &mut budget,
                )?;
            }
            ICalendarMethod::Refresh => {
                if !snapshots
                    .components
                    .values()
                    .any(|instance| instance.attendee_by_email(&sender).is_some())
                {
                    return Err(ItipError::SenderIsNotParticipant(sender));
                }
                let message = organizer_request_full(ical, &snapshots, None, false)?
                    .into_iter()
                    .next()
                    .ok_or(ItipError::NothingToSend)?;
                return itip_messages_per_recipient(
                    vec![ItipMessage {
                        to: vec![sender],
                        ..message
                    }],
                    policy,
                )?
                .into_iter()
                .next()
                .map(MergeResult::Message)
                .ok_or(ItipError::NothingToSend);
            }
            _ => return Err(ItipError::UnsupportedMethod(method.clone())),
        }
    } else {
        if snapshots.organizer.email.email != sender {
            match method {
                ICalendarMethod::Request => {
                    return delegated_request(&snapshots, &itip_snapshots, &sender);
                }
                ICalendarMethod::Add | ICalendarMethod::Cancel => {
                    return Err(ItipError::SenderIsNotOrganizer);
                }
                _ => {}
            }
        }

        // Handle organizer and attendees updates
        match method {
            ICalendarMethod::Request => {
                let itip_main = itip_snapshots.main_instance().map(|main| main.comp);
                let main = itip_main.or(stored_main);
                let itip_series =
                    LazyCell::new(|| Series::new(itip, itip_main, policy.max_instances));
                let series = || {
                    if itip_main.is_some() {
                        &*itip_series
                    } else {
                        &*series
                    }
                };
                for itip_snapshot in
                    align_instances(&snapshots, &mut itip_snapshots, main, method, series)
                {
                    merge_actions.push(budget.component(added_instance(
                        ical,
                        stored_main,
                        itip_snapshot.comp,
                        new_instance_entries(&itip_snapshot),
                    ))?);
                }
                let full_update_sequence = itip_snapshots
                    .components
                    .get(&InstanceId::Main)
                    .map(|snapshot| snapshot.sequence.unwrap_or_default());
                for (instance_id, itip_snapshot) in &itip_snapshots.components {
                    let itip_component = &itip.components[itip_snapshot.comp_id as usize];

                    if let Some(snapshot) = snapshots.components.get(instance_id) {
                        // Merge instances
                        if itip_snapshot.sequence.unwrap_or_default()
                            >= snapshot.sequence.unwrap_or_default()
                        {
                            let mut changed_entries = itip_snapshot
                                .entries
                                .symmetric_difference(&snapshot.entries)
                                .map(|entry| entry.name.clone())
                                .collect::<AHashSet<_>>();
                            if itip_snapshot.attendees != snapshot.attendees {
                                changed_entries.insert(ICalendarProperty::Attendee);
                            }
                            if itip_snapshot.dtstamp.is_some()
                                && itip_snapshot.dtstamp != snapshot.dtstamp
                            {
                                changed_entries.insert(ICalendarProperty::Dtstamp);
                            }
                            changed_entries.insert(ICalendarProperty::Sequence);
                            changed_entries
                                .extend(cdo_status_names(itip_component, snapshot.comp).cloned());
                            if !itip_component
                                .entries
                                .iter()
                                .filter(|entry| entry.name == ICalendarProperty::StyledDescription)
                                .eq(snapshot.comp.entries.iter().filter(|entry| {
                                    entry.name == ICalendarProperty::StyledDescription
                                }))
                            {
                                changed_entries.insert(ICalendarProperty::StyledDescription);
                            }

                            if !changed_entries.is_empty() {
                                let mut entries = itip_component
                                    .entries
                                    .iter()
                                    .filter(|entry| changed_entries.contains(&entry.name))
                                    .cloned()
                                    .collect();
                                adopt_if_accepted(itip_snapshot, &mut entries);
                                merge_actions.push(MergeAction::RemoveEntries {
                                    component_id: snapshot.comp_id,
                                    entries: changed_entries,
                                });
                                merge_actions.push(MergeAction::AddEntries {
                                    component_id: snapshot.comp_id,
                                    entries,
                                });
                            }
                        } else {
                            return Err(ItipError::OutOfSequence);
                        }
                    } else {
                        // Add instance
                        let mut entries = new_instance_entries(itip_snapshot);
                        if let InstanceId::Recurrence(recurrence_id) = instance_id
                            && let Some(main) = main
                            && let Some(entry) = itip_snapshot.recurrence_entry(recurrence_id)
                            && is_zoned(entry)
                            && !same_form(entry, main)
                            && itip_snapshot.has_known_recurrence_zone(entry)
                            && let Some(aligned) = series().recurrence_id(entry, recurrence_id.date)
                            && let Some(entry) = entries
                                .iter_mut()
                                .find(|entry| entry.name == ICalendarProperty::RecurrenceId)
                        {
                            *entry = aligned;
                        }
                        merge_actions.push(budget.component(added_instance(
                            ical,
                            snapshots.alarm_source(instance_id),
                            itip_component,
                            entries,
                        ))?);
                    }
                }

                if let Some(sequence) = full_update_sequence {
                    for (instance_id, snapshot) in &snapshots.components {
                        if snapshot.sequence.unwrap_or_default() <= sequence
                            && !itip_snapshots.components.contains_key(instance_id)
                        {
                            // Remove instance
                            merge_actions.push(MergeAction::RemoveComponent {
                                component_id: snapshot.comp_id,
                            });
                        }
                    }
                }
            }
            ICalendarMethod::Add => {
                for (instance_id, itip_snapshot) in &itip_snapshots.components {
                    if !snapshots.components.contains_key(instance_id) {
                        let itip_component = &itip.components[itip_snapshot.comp_id as usize];
                        merge_actions.push(budget.component(added_instance(
                            ical,
                            snapshots.alarm_source(instance_id),
                            itip_component,
                            new_instance_entries(itip_snapshot),
                        ))?);
                    }
                }
            }
            ICalendarMethod::Cancel => {
                let mut cancel_all_instances = false;
                merge_actions.extend(
                    align_instances(&snapshots, &mut itip_snapshots, stored_main, method, || {
                        &*series
                    })
                    .iter()
                    .map(|itip_snapshot| MergeAction::AddComponent {
                        components: vec![cancelled_component(itip_snapshot)],
                    }),
                );
                for (instance_id, itip_snapshot) in &itip_snapshots.components {
                    if let Some(snapshot) = snapshots.components.get(instance_id) {
                        if itip_snapshot.sequence.unwrap_or_default()
                            >= snapshot.sequence.unwrap_or_default()
                        {
                            // Cancel instance
                            let itip_component = itip_snapshot.comp;
                            merge_actions.push(MergeAction::RemoveEntries {
                                component_id: snapshot.comp_id,
                                entries: [
                                    ICalendarProperty::Organizer,
                                    ICalendarProperty::Attendee,
                                    ICalendarProperty::Status,
                                    ICalendarProperty::Sequence,
                                ]
                                .into_iter()
                                .collect(),
                            });
                            merge_actions.push(MergeAction::AddEntries {
                                component_id: snapshot.comp_id,
                                entries: itip_component
                                    .entries
                                    .iter()
                                    .filter(|entry| {
                                        matches!(
                                            entry.name,
                                            ICalendarProperty::Organizer
                                                | ICalendarProperty::Attendee
                                        )
                                    })
                                    .cloned()
                                    .chain([ICalendarEntry {
                                        name: ICalendarProperty::Status,
                                        params: vec![],
                                        values: [ICalendarValue::Status(
                                            ICalendarStatus::Cancelled,
                                        )]
                                        .into(),
                                    }])
                                    .collect(),
                            });
                            cancel_all_instances =
                                cancel_all_instances || instance_id == &InstanceId::Main;
                        } else {
                            return Err(ItipError::OutOfSequence);
                        }
                    } else if let InstanceId::Recurrence(recurrence_id) = instance_id
                        && let Some(source) = snapshots.occurrence_source(recurrence_id)
                        && let Some(components) =
                            cancelled_occurrence(&series, source, itip_snapshot, recurrence_id)
                    {
                        merge_actions.push(budget.component(components)?);
                    } else {
                        merge_actions.push(MergeAction::AddComponent {
                            components: vec![cancelled_component(itip_snapshot)],
                        });
                    }
                }

                if cancel_all_instances {
                    // Remove all instances
                    let itip_main = itip_snapshots.components.get(&InstanceId::Main).unwrap();
                    let entries = itip_main
                        .comp
                        .entries
                        .iter()
                        .filter(|entry| {
                            matches!(
                                entry.name,
                                ICalendarProperty::Organizer | ICalendarProperty::Attendee
                            )
                        })
                        .cloned()
                        .chain([ICalendarEntry {
                            name: ICalendarProperty::Status,
                            params: vec![],
                            values: [ICalendarValue::Status(ICalendarStatus::Cancelled)].into(),
                        }])
                        .collect::<Vec<_>>();
                    let entries_size = SizeWriter::ical_entries(&entries);
                    for (instance_id, snapshot) in &snapshots.components {
                        if !itip_snapshots.components.contains_key(instance_id) {
                            budget.take(entries_size)?;
                            merge_actions.push(MergeAction::RemoveEntries {
                                component_id: snapshot.comp_id,
                                entries: [
                                    ICalendarProperty::Organizer,
                                    ICalendarProperty::Attendee,
                                    ICalendarProperty::Status,
                                ]
                                .into_iter()
                                .collect(),
                            });
                            merge_actions.push(MergeAction::AddEntries {
                                component_id: snapshot.comp_id,
                                entries: entries.clone(),
                            });
                        }
                    }
                }
            }
            ICalendarMethod::Reply
                if itip_snapshots.components.values().any(|snapshot| {
                    snapshot.external_attendees().any(|a| {
                        a.email.email == sender && a.delegated_from.iter().any(|a| a.is_local)
                    })
                }) =>
            {
                handle_reply(
                    &series,
                    &snapshots,
                    &mut itip_snapshots,
                    &sender,
                    ReplyKind::Reply(UninvitedReply::Refuse),
                    &mut merge_actions,
                    &mut budget,
                )?;
            }
            _ => return Err(ItipError::UnsupportedMethod(method.clone())),
        }
    }

    if !merge_actions.is_empty() {
        Ok(MergeResult::Actions(merge_actions))
    } else {
        Ok(MergeResult::None)
    }
}

pub fn itip_import_message(ical: &mut ICalendar) -> Result<(), ItipError> {
    let mut expect_object_type = None;
    for comp in ical.components.iter_mut() {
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

pub fn itip_add_uninvited_attendee(ical: &mut ICalendar, recipient: &str) {
    for comp in ical.components.iter_mut() {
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

const DELEGATOR_PARAMETERS: [ICalendarParameterName; 2] = [
    ICalendarParameterName::Partstat,
    ICalendarParameterName::DelegatedTo,
];
const DELEGATE_PARAMETERS: [ICalendarParameterName; 3] = [
    ICalendarParameterName::DelegatedFrom,
    ICalendarParameterName::Rsvp,
    ICalendarParameterName::Role,
];

fn delegated_request(
    snapshots: &ItipSnapshots<'_>,
    itip_snapshots: &ItipSnapshots<'_>,
    sender: &str,
) -> Result<MergeResult, ItipError> {
    if itip_snapshots.components.len() != snapshots.components.len() {
        return Err(ItipError::SenderIsNotOrganizer);
    }
    let mut merge_actions = Vec::new();
    let mut emails = AHashSet::new();
    for (instance_id, itip_snapshot) in &itip_snapshots.components {
        let Some(snapshot) = snapshots.components.get(instance_id) else {
            return Err(ItipError::SenderIsNotOrganizer);
        };
        let (Some(delegator), Some(itip_delegator)) = (
            snapshot.attendee_by_email(sender),
            itip_snapshot.attendee_by_email(sender),
        ) else {
            return Err(ItipError::SenderIsNotOrganizer);
        };
        let Some(itip_delegate) = itip_delegator
            .delegated_to
            .iter()
            .filter(|delegate| delegate.is_local)
            .find_map(|delegate| itip_snapshot.attendee_by_email(&delegate.email))
            .filter(|delegate| delegate.is_delegated_from(itip_delegator))
        else {
            return Err(ItipError::SenderIsNotOrganizer);
        };
        let Some(delegate) = snapshot.attendee_by_email(&itip_delegate.email.email) else {
            return Err(ItipError::SenderIsNotOrganizer);
        };
        if itip_snapshot.sequence.unwrap_or_default() != snapshot.sequence.unwrap_or_default()
            || itip_snapshot.entries != snapshot.entries
            || !same_attendees(snapshot, itip_snapshot, &mut emails)
            || itip_delegate
                .delegated_from
                .iter()
                .any(|from| from.email != sender && !delegate.delegated_from.contains(from))
            || itip_delegate
                .role
                .is_some_and(|role| Some(role) != delegator.role && Some(role) != delegate.role)
        {
            return Err(ItipError::SenderIsNotOrganizer);
        }

        let marks_delegated = itip_delegator.part_stat
            == Some(&ICalendarParticipationStatus::Delegated)
            && delegator.part_stat != itip_delegator.part_stat;
        if marks_delegated || delegator.delegated_to != itip_delegator.delegated_to {
            EntryChange::copied_parameters(
                delegator.entry_id,
                itip_snapshot,
                itip_delegator,
                if marks_delegated {
                    &DELEGATOR_PARAMETERS
                } else {
                    &[ICalendarParameterName::DelegatedTo]
                },
            )
            .push_actions(snapshot.comp_id, &mut merge_actions);
        }
        if delegate.delegated_from != itip_delegate.delegated_from
            || delegate.rsvp != itip_delegate.rsvp
            || delegate.role != itip_delegate.role
        {
            EntryChange::copied_parameters(
                delegate.entry_id,
                itip_snapshot,
                itip_delegate,
                &DELEGATE_PARAMETERS,
            )
            .push_actions(snapshot.comp_id, &mut merge_actions);
        }
    }

    Ok(if merge_actions.is_empty() {
        MergeResult::None
    } else {
        MergeResult::Actions(merge_actions)
    })
}

fn same_attendees<'s>(
    snapshot: &'s ItipSnapshot<'_>,
    itip_snapshot: &ItipSnapshot<'_>,
    emails: &mut AHashSet<&'s str>,
) -> bool {
    emails.clear();
    emails.extend(
        snapshot
            .attendees
            .iter()
            .map(|attendee| attendee.email.email.as_str()),
    );
    emails.len() == snapshot.attendees.len()
        && itip_snapshot
            .attendees
            .iter()
            .all(|attendee| emails.remove(attendee.email.email.as_str()))
        && emails.is_empty()
}

fn handle_reply<'x, F: FnOnce() -> Series<'x>>(
    series: &LazyCell<Series<'x>, F>,
    snapshots: &ItipSnapshots<'_>,
    itip_snapshots: &mut ItipSnapshots<'_>,
    sender: &str,
    kind: ReplyKind,
    merge_actions: &mut Vec<MergeAction>,
    budget: &mut CopyBudget,
) -> Result<(), ItipError> {
    let unmatched = align_instances(
        snapshots,
        itip_snapshots,
        snapshots.main_instance().map(|main| main.comp),
        kind.method(),
        || &**series,
    );
    if unmatched
        .iter()
        .any(|itip_snapshot| itip_snapshot.attendee_by_email(sender).is_none())
    {
        return Err(ItipError::SenderIsNotParticipant(sender.to_string()));
    }

    let replied_dates = itip_snapshots
        .components
        .keys()
        .filter_map(|instance_id| match instance_id {
            InstanceId::Recurrence(recurrence_id) => Some(recurrence_id.date),
            InstanceId::Main => None,
        })
        .collect::<AHashSet<_>>();

    for (instance_id, itip_snapshot) in &itip_snapshots.components {
        let Some(updated_attendee) = itip_snapshot.attendee_by_email(sender) else {
            return Err(ItipError::SenderIsNotParticipant(sender.to_string()));
        };

        if let Some((answered_id, snapshot)) = snapshots.matching_instance(instance_id) {
            let attendee = snapshot.attendee_by_email(sender);
            let participation =
                EntryChange::reply(snapshot, attendee, itip_snapshot, updated_attendee, kind)?;
            if attendee.is_none() && !participation.is_empty() {
                for (other_id, other) in &snapshots.components {
                    if let InstanceId::Recurrence(other_recurrence) = other_id
                        && answered_id.covers(other_recurrence)
                        && !replied_dates.contains(&other_recurrence.date)
                        && other.attendee_by_email(sender).is_none()
                    {
                        for change in
                            EntryChange::reply(other, None, itip_snapshot, updated_attendee, kind)?
                        {
                            budget
                                .change(change)?
                                .push_actions(other.comp_id, merge_actions);
                        }
                    }
                }
            }
            if !participation.is_empty()
                && let Some(attendee) = attendee
            {
                for (other_id, other) in &snapshots.components {
                    if let InstanceId::Recurrence(other_recurrence) = other_id
                        && answered_id.covers(other_recurrence)
                        && !replied_dates.contains(&other_recurrence.date)
                        && let Some(other_attendee) = other.attendee_by_email(sender)
                        && other_attendee == attendee
                    {
                        for change in EntryChange::participation(
                            other,
                            other_attendee,
                            itip_snapshot,
                            updated_attendee,
                            kind,
                        ) {
                            budget
                                .change(change)?
                                .push_actions(other.comp_id, merge_actions);
                        }
                    }
                }
            }
            for change in participation.into_iter().chain(EntryChange::todo_progress(
                snapshot,
                itip_snapshot,
                kind,
            )) {
                change.push_actions(snapshot.comp_id, merge_actions);
            }
        } else if let InstanceId::Recurrence(recurrence_id) = instance_id
            && let Some(source) = snapshots.occurrence_source(recurrence_id)
        {
            let attendee = source.attendee_by_email(sender);
            let participation =
                EntryChange::reply(source, attendee, itip_snapshot, updated_attendee, kind)?;
            let progress = EntryChange::todo_progress(source, itip_snapshot, kind);
            let reports_progress = matches!(
                &progress,
                Some(EntryChange::Entries { add, .. })
                    if add.iter().any(|entry| !source.comp.entries.contains(entry))
            );
            let is_unchanged = match attendee {
                Some(attendee) => !attendee.answers_differently(updated_attendee, kind),
                None => participation.is_empty(),
            };
            if is_unchanged && !reports_progress {
                continue;
            }
            if !series.has_occurrence(recurrence_id.date) {
                continue;
            }

            let mut occurrence = source.comp.clone();
            for change in participation.into_iter().chain(progress) {
                change.apply(&mut occurrence);
            }
            if let Some(components) = itip_snapshot
                .recurrence_entry(recurrence_id)
                .and_then(|entry| series.occurrence(occurrence, entry, recurrence_id.date))
            {
                merge_actions.push(budget.component(components)?);
            }
        }
    }

    Ok(())
}

fn align_instances<'x, 'y>(
    snapshots: &ItipSnapshots<'_>,
    itip_snapshots: &mut ItipSnapshots<'x>,
    main: Option<&ICalendarComponent>,
    method: &ICalendarMethod,
    series: impl FnOnce() -> &'y Series<'y>,
) -> Vec<ItipSnapshot<'x>> {
    let mut unmatched = Vec::new();
    if !main
        .and_then(|main| main.property(&ICalendarProperty::Dtstart))
        .is_some_and(|start| {
            date_time(start).is_some_and(|date| !date.has_time()) || !is_zoned(start)
        })
    {
        return unmatched;
    }
    let is_answer = matches!(method, ICalendarMethod::Reply | ICalendarMethod::Counter);
    let stored_zoned = |snapshot: &ItipSnapshot<'_>| {
        snapshot
            .comp
            .property(&ICalendarProperty::RecurrenceId)
            .is_some_and(is_zoned)
    };
    let zoned = itip_snapshots
        .components
        .iter()
        .filter_map(|(instance_id, itip_snapshot)| match instance_id {
            InstanceId::Recurrence(recurrence_id) => {
                let entry = itip_snapshot
                    .recurrence_entry(recurrence_id)
                    .filter(|entry| is_zoned(entry))?;
                let stored = if is_answer {
                    snapshots
                        .matching_instance(instance_id)
                        .map(|(_, snapshot)| snapshot)
                } else {
                    snapshots.components.get(instance_id)
                };
                (!stored.is_some_and(stored_zoned)).then(|| (recurrence_id.clone(), entry))
            }
            InstanceId::Main => None,
        })
        .collect::<Vec<_>>();
    if zoned.is_empty() {
        return unmatched;
    }

    let series = series();
    let mut aligned = Vec::with_capacity(zoned.len());
    for (recurrence_id, entry) in zoned {
        let date = series.named_occurrence(entry, recurrence_id.date, |date| {
            [false, true].into_iter().any(|this_and_future| {
                snapshots
                    .components
                    .get(&InstanceId::Recurrence(RecurrenceId {
                        date,
                        this_and_future,
                        ..recurrence_id
                    }))
                    .is_some_and(|snapshot| !stored_zoned(snapshot))
            })
        });
        if date == Some(recurrence_id.date) {
            continue;
        }
        let Some(itip_snapshot) = itip_snapshots
            .components
            .remove(&InstanceId::Recurrence(recurrence_id.clone()))
        else {
            continue;
        };
        match date {
            Some(date) => aligned.push((
                InstanceId::Recurrence(RecurrenceId {
                    date,
                    ..recurrence_id
                }),
                itip_snapshot,
            )),
            None => unmatched.push(itip_snapshot),
        }
    }
    for (instance_id, itip_snapshot) in aligned {
        match itip_snapshots.components.entry(instance_id) {
            Entry::Vacant(entry) => {
                entry.insert(itip_snapshot);
            }
            Entry::Occupied(_) => unmatched.push(itip_snapshot),
        }
    }
    unmatched
}

fn date_time(entry: &ICalendarEntry) -> Option<&PartialDateTime> {
    entry.values.first()?.as_partial_date_time()
}

fn is_zoned(entry: &ICalendarEntry) -> bool {
    entry.tz_id().is_some() || date_time(entry).is_some_and(PartialDateTime::has_zone)
}

fn same_form(entry: &ICalendarEntry, main: &ICalendarComponent) -> bool {
    main.property(&ICalendarProperty::Dtstart)
        .is_some_and(|start| {
            let form = |entry: &ICalendarEntry| {
                date_time(entry).map(|date| (date.has_time(), date.has_zone()))
            };
            entry.tz_id() == start.tz_id() && form(entry) == form(start)
        })
}

impl<'x> ItipSnapshots<'x> {
    fn alarm_source(&self, instance_id: &InstanceId) -> Option<&'x ICalendarComponent> {
        match instance_id {
            InstanceId::Recurrence(recurrence_id) => self
                .occurrence_source(recurrence_id)
                .map(|source| source.comp),
            InstanceId::Main => None,
        }
    }
}

const APPLE_ALARM_UID: &str = "X-WR-ALARMUID";

fn added_instance(
    ical: &ICalendar,
    alarm_source: Option<&ICalendarComponent>,
    itip_component: &ICalendarComponent,
    entries: Vec<ICalendarEntry>,
) -> Vec<ICalendarComponent> {
    let is_cancelled = itip_component
        .property(&ICalendarProperty::Status)
        .and_then(|entry| entry.values.first())
        .is_some_and(|status| matches!(status, ICalendarValue::Status(ICalendarStatus::Cancelled)));
    let mut components = vec![ICalendarComponent {
        component_type: itip_component.component_type.clone(),
        entries,
        component_ids: vec![],
    }];
    components.extend(
        alarm_source
            .filter(|_| !is_cancelled)
            .into_iter()
            .flat_map(|source| &source.component_ids)
            .filter_map(|id| ical.component_by_id(*id))
            .filter(|alarm| is_repeated_alarm(alarm))
            .take(MAX_USER_ALERTS)
            .map(copied_alarm),
    );
    let alarm_ids = (1u32..).take(components.len() - 1).collect();
    if let Some(instance) = components.first_mut() {
        instance.component_ids = alarm_ids;
    }
    components
}

fn is_repeated_alarm(component: &ICalendarComponent) -> bool {
    component.component_type == ICalendarComponentType::VAlarm
        && component
            .property(&ICalendarProperty::Trigger)
            .and_then(|entry| entry.values.first())
            .is_some_and(|trigger| matches!(trigger, ICalendarValue::Duration(_)))
        && component.snoozed_alarms().next().is_none()
}

fn copied_alarm(alarm: &ICalendarComponent) -> ICalendarComponent {
    ICalendarComponent {
        component_type: ICalendarComponentType::VAlarm,
        entries: alarm
            .entries
            .iter()
            .filter(|entry| match &entry.name {
                ICalendarProperty::Uid
                | ICalendarProperty::RelatedTo
                | ICalendarProperty::Acknowledged => false,
                ICalendarProperty::Other(name) => !name.eq_ignore_ascii_case(APPLE_ALARM_UID),
                _ => true,
            })
            .cloned()
            .collect(),
        component_ids: vec![],
    }
}

fn cancelled_component(itip_snapshot: &ItipSnapshot<'_>) -> ICalendarComponent {
    ICalendarComponent {
        component_type: itip_snapshot.comp.component_type.clone(),
        entries: itip_snapshot
            .comp
            .entries
            .iter()
            .filter(|entry| {
                !matches!(
                    entry.name,
                    ICalendarProperty::Status | ICalendarProperty::Other(_)
                )
            })
            .cloned()
            .chain([ICalendarEntry {
                name: ICalendarProperty::Status,
                params: vec![],
                values: [ICalendarValue::Status(ICalendarStatus::Cancelled)].into(),
            }])
            .collect(),
        component_ids: vec![],
    }
}

fn cancelled_occurrence(
    series: &Series<'_>,
    source: &ItipSnapshot<'_>,
    itip_snapshot: &ItipSnapshot<'_>,
    recurrence_id: &RecurrenceId,
) -> Option<Vec<ICalendarComponent>> {
    if !series.has_occurrence(recurrence_id.date) {
        return None;
    }
    let recurrence_entry = itip_snapshot.recurrence_entry(recurrence_id)?;
    let occurrence = ICalendarComponent {
        component_type: source.comp.component_type.clone(),
        entries: source
            .comp
            .entries
            .iter()
            .filter(|entry| {
                !matches!(
                    entry.name,
                    ICalendarProperty::Status
                        | ICalendarProperty::Sequence
                        | ICalendarProperty::Dtstamp
                )
            })
            .chain(itip_snapshot.comp.entries.iter().filter(|entry| {
                matches!(
                    entry.name,
                    ICalendarProperty::Sequence | ICalendarProperty::Dtstamp
                )
            }))
            .cloned()
            .chain([ICalendarEntry {
                name: ICalendarProperty::Status,
                params: vec![],
                values: [ICalendarValue::Status(ICalendarStatus::Cancelled)].into(),
            }])
            .collect(),
        component_ids: Vec::new(),
    };
    series.occurrence(occurrence, recurrence_entry, recurrence_id.date)
}

impl EntryChange {
    fn reply(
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

    fn participation(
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
            // Update participant status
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

            // RFC 6638 4.2: the status defaults to 2.0 when the reply carries none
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

            // Add unknown delegated attendees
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
                                changes.push(EntryChange::Parameters {
                                    entry_id: delegated.entry_id,
                                    remove: vec![
                                        ICalendarParameterName::DelegatedTo,
                                        ICalendarParameterName::DelegatedFrom,
                                        ICalendarParameterName::Partstat,
                                        ICalendarParameterName::Rsvp,
                                        ICalendarParameterName::ScheduleStatus,
                                        ICalendarParameterName::Role,
                                    ],
                                    add: itip_component.entries[itip_delegated.entry_id as usize]
                                        .params
                                        .iter()
                                        .filter(|param| {
                                            matches!(
                                                param.name,
                                                ICalendarParameterName::DelegatedTo
                                                    | ICalendarParameterName::DelegatedFrom
                                                    | ICalendarParameterName::Partstat
                                                    | ICalendarParameterName::Rsvp
                                                    | ICalendarParameterName::ScheduleStatus
                                                    | ICalendarParameterName::Role
                                            )
                                        })
                                        .cloned()
                                        .collect(),
                                });
                            }
                        } else {
                            changes.push(EntryChange::Entries {
                                remove: AHashSet::new(),
                                add: vec![
                                    itip_component.entries[itip_delegated.entry_id as usize]
                                        .clone(),
                                ],
                            });
                        }
                    }
                }
            }
        }

        changes
    }

    fn copied_parameters(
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
                .filter(|param| names.contains(&param.name))
                .cloned()
                .collect(),
        }
    }

    fn todo_progress(
        snapshot: &ItipSnapshot<'_>,
        itip_snapshot: &ItipSnapshot<'_>,
        kind: ReplyKind,
    ) -> Option<EntryChange> {
        // Add changed properties for VTODO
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

    fn push_actions(self, component_id: u16, merge_actions: &mut Vec<MergeAction>) {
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

    fn apply(self, component: &mut ICalendarComponent) {
        match self {
            EntryChange::Parameters {
                entry_id,
                remove,
                add,
            } => {
                if let Some(entry) = component.entries.get_mut(usize::from(entry_id)) {
                    entry.params.retain(|param| !remove.contains(&param.name));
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

impl InstanceId {
    fn covers(&self, occurrence: &RecurrenceId) -> bool {
        match self {
            InstanceId::Main => true,
            InstanceId::Recurrence(range) => range.this_and_future && occurrence.date > range.date,
        }
    }
}

impl Attendee<'_> {
    fn answers_differently(&self, reply: &Attendee<'_>, kind: ReplyKind) -> bool {
        kind.changes_part_stat(self, reply)
            || (kind.is_full() && self.delegated_to != reply.delegated_to)
    }
}

pub fn itip_merge_changes(
    ical: &mut ICalendar,
    itip: &ICalendar,
    changes: Vec<MergeAction>,
) -> Result<(), ItipError> {
    let mut remove_component_ids: Vec<u32> = Vec::new();
    for action in changes {
        match action {
            MergeAction::AddEntries {
                component_id,
                entries,
            } => {
                let component = &mut ical.components[component_id as usize];
                component.entries.extend(entries);
            }
            MergeAction::RemoveEntries {
                component_id,
                entries,
            } => {
                let component = &mut ical.components[component_id as usize];
                component
                    .entries
                    .retain(|entry| !entries.contains(&entry.name));
            }
            MergeAction::AddParameters {
                component_id,
                entry_id,
                parameters,
            } => {
                ical.components[component_id as usize].entries[entry_id as usize]
                    .params
                    .extend(parameters);
            }
            MergeAction::RemoveParameters {
                component_id,
                entry_id,
                parameters,
            } => {
                ical.components[component_id as usize].entries[entry_id as usize]
                    .params
                    .retain(|param| !parameters.contains(&param.name));
            }
            MergeAction::AddComponent { mut components } => {
                let comp_id = ical.components.len() as u32;
                if let Some(root) = ical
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
                    ical.components.extend(components);
                }
            }
            MergeAction::RemoveComponent { component_id } => {
                remove_component_ids.push(component_id as u32);
            }
        }
    }

    if !remove_component_ids.is_empty() && !ical.remove_component_ids(&remove_component_ids) {
        return Err(ItipError::CannotModifyInstance);
    }

    merge_timezones(ical, itip);
    Ok(())
}

fn merge_timezones(ical: &mut ICalendar, itip: &ICalendar) {
    let Some(root) = ical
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
            ical.component_by_id(*component_id)
                .is_none_or(|comp| comp.component_type != ICalendarComponentType::VTimezone)
        })
        .unwrap_or(root.component_ids.len());

    let mut defined: AHashSet<&str> = ical.timezones().filter_map(timezone_id).collect();
    let referenced: AHashSet<&str> = ical
        .components
        .iter()
        .filter(|component| component.component_type != ICalendarComponentType::VTimezone)
        .flat_map(|component| &component.entries)
        .filter_map(|entry| entry.tz_id())
        .collect();
    let missing: Vec<&ICalendarComponent> = itip
        .timezones()
        .filter(|tz| {
            timezone_id(tz).is_some_and(|tz_id| referenced.contains(tz_id) && defined.insert(tz_id))
        })
        .collect();

    for tz in missing {
        let tz_component_id = ical.components.len() as u32;
        ical.components.reserve(tz.component_ids.len() + 1);
        ical.components.push(ICalendarComponent {
            component_type: ICalendarComponentType::VTimezone,
            entries: tz.entries.clone(),
            component_ids: Vec::new(),
        });
        ical.components.extend(
            tz.component_ids
                .iter()
                .filter_map(|component_id| itip.component_by_id(*component_id))
                .map(|item| ICalendarComponent {
                    component_type: item.component_type.clone(),
                    entries: item.entries.clone(),
                    component_ids: Vec::new(),
                }),
        );
        let last_item_id = ical.components.len() as u32;
        if let Some(tz_component) = ical.components.get_mut(tz_component_id as usize) {
            tz_component.component_ids = (tz_component_id + 1..last_item_id).collect();
        }
        if let Some(root) = ical.components.first_mut() {
            root.component_ids.insert(insert_at, tz_component_id);
            insert_at += 1;
        }
    }

    ical.add_missing_timezones();
}

fn timezone_id(component: &ICalendarComponent) -> Option<&str> {
    component
        .property(&ICalendarProperty::Tzid)
        .and_then(|entry| entry.values.first())
        .and_then(|value| value.as_text())
}

pub fn itip_method(ical: &ICalendar) -> Result<&ICalendarMethod, ItipError> {
    ical.components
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

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/scheduling/inbound/tests.rs"]
mod tests;
