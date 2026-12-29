/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{
    Attendee, Email, InstanceId, ItipDateTime, ItipEntries, ItipEntryValue, ItipError, ItipMessage,
    ItipSnapshot, ItipSnapshots, ItipSummary, RecurrenceId,
    itip::{ItipExport, ItipExportAs, ItipExportComponent},
    recipient::series::Series,
    sender::Unanswered,
};
use ahash::{AHashMap, AHashSet};
use calcard::{
    common::PartialDateTime,
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarMethod, ICalendarParameter,
        ICalendarParameterName, ICalendarParticipationStatus, ICalendarProperty, ICalendarValue,
    },
};
use std::cell::LazyCell;

trait ReplyComments {
    fn drop_unchanged_comments(&mut self, old: Option<&Self>, new: &Self);
    fn comments(&self) -> impl Iterator<Item = &[ICalendarValue]>;
}

struct AttendeeReply<'x> {
    itip: &'x ItipSnapshots<'x>,
    old_itip: &'x ItipSnapshots<'x>,
    dt_stamp: &'x PartialDateTime,
    message: ICalendar,
    from: Option<&'x str>,
    recipients: AHashSet<&'x str>,
    new_delegates: AHashSet<&'x str>,
    answer: Option<(AnswerScope, &'x ICalendarParticipationStatus)>,
    instances: Vec<InstanceId>,
    old_exclusions: AHashSet<i64>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum AnswerScope {
    Kept(InstanceId),
    Removed(InstanceId),
}

impl ItipSnapshots<'_> {
    pub(crate) fn attendee_update(
        self,
        new_ical: &ICalendar,
        old_itip: ItipSnapshots<'_>,
        max_instances: usize,
    ) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        let dt_stamp = PartialDateTime::now();
        let mut reply = AttendeeReply {
            itip: &self,
            old_itip: &old_itip,
            dt_stamp: &dt_stamp,
            message: ICalendar::itip_message(ICalendarMethod::Reply, 1),
            from: None,
            recipients: AHashSet::new(),
            new_delegates: AHashSet::new(),
            answer: None,
            instances: Vec::new(),
            old_exclusions: old_itip
                .main_instance()
                .into_iter()
                .flat_map(ItipSnapshot::excluded_dates)
                .collect(),
        };

        for (instance_id, instance) in &self.components {
            if let Some(old_instance) = old_itip.components.get(instance_id) {
                reply.update_instance(instance_id, instance, old_instance)?;
            } else {
                reply.add_instance(instance_id, instance)?;
            }
        }
        let series = LazyCell::new(|| {
            let main = self.main_instance().map(|main| main.comp);
            Series::new(new_ical, main, max_instances)
        });
        for (instance_id, old_instance) in &old_itip.components {
            if !self.components.contains_key(instance_id) {
                let source = match instance_id {
                    InstanceId::Recurrence(recurrence_id)
                        if series.has_occurrence(recurrence_id.date) =>
                    {
                        self.occurrence_source(recurrence_id)
                    }
                    InstanceId::Recurrence(_) | InstanceId::Main => None,
                };
                reply.remove_instance(instance_id, old_instance, source)?;
            }
        }

        reply.into_messages(new_ical)
    }

    pub(crate) fn decline<'x>(
        &'x self,
        instance_id: &'x InstanceId,
        comp: &'x ItipSnapshot<'x>,
        dt_stamp: &'x PartialDateTime,
        email_rcpt: &mut AHashSet<&'x str>,
        unanswered: Unanswered,
    ) -> Option<(ICalendarComponent, &'x Email)> {
        let component = comp.comp;
        let mut cancel_comp = ICalendarComponent {
            component_type: component.component_type.clone(),
            entries: Vec::with_capacity(5),
            component_ids: vec![],
        };

        let mut local_attendee: Option<&Attendee<'_>> = None;
        let mut delegated_from = None;

        for attendee in &comp.attendees {
            if attendee.email.is_local {
                if attendee.expects_reply()
                    && match attendee.part_stat {
                        Some(
                            ICalendarParticipationStatus::Declined
                            | ICalendarParticipationStatus::Delegated,
                        ) => attendee.force_send.is_some(),
                        Some(ICalendarParticipationStatus::NeedsAction) => {
                            unanswered == Unanswered::Decline
                        }
                        _ => true,
                    }
                    && local_attendee
                        .is_none_or(|current| attendee.local_order() < current.local_order())
                {
                    local_attendee = Some(attendee);
                }
            } else if attendee.delegated_to.iter().any(|d| d.is_local) {
                let mut entry = component.entries[attendee.entry_id as usize].clone();
                entry.params.retain(|param| {
                    !matches!(
                        param.name,
                        ICalendarParameterName::ScheduleStatus
                            | ICalendarParameterName::ScheduleAgent
                            | ICalendarParameterName::ScheduleForceSend
                    )
                });
                cancel_comp.entries.push(entry);
                if attendee.send_update_messages() {
                    delegated_from = Some(&attendee.email.email);
                }
            }
        }

        local_attendee.map(|local_attendee| {
            cancel_comp.add_property(
                ICalendarProperty::Organizer,
                ICalendarValue::Text(self.organizer.email.to_string()),
            );
            cancel_comp.add_property_with_params(
                ICalendarProperty::Attendee,
                [ICalendarParameter::partstat(
                    ICalendarParticipationStatus::Declined,
                )],
                ICalendarValue::Text(local_attendee.email.to_string()),
            );
            cancel_comp.add_uid(self.uid);
            cancel_comp.add_dtstamp(dt_stamp.clone());
            cancel_comp.add_sequence(comp.sequence.unwrap_or_default());
            cancel_comp.entries.extend(
                component
                    .entries
                    .iter()
                    .filter(|e| {
                        matches!(
                            e.name,
                            ICalendarProperty::Dtstart
                                | ICalendarProperty::Dtend
                                | ICalendarProperty::Duration
                                | ICalendarProperty::Due
                                | ICalendarProperty::Description
                                | ICalendarProperty::Summary
                        )
                    })
                    .cloned(),
            );

            if let InstanceId::Recurrence(recurrence_id) = instance_id {
                cancel_comp
                    .entries
                    .push(component.entries[recurrence_id.entry_id as usize].clone());
            }
            if let Some(delegated_from) = delegated_from {
                email_rcpt.insert(delegated_from);
            }

            (cancel_comp, &local_attendee.email)
        })
    }
}

impl<'x> AttendeeReply<'x> {
    fn update_instance(
        &mut self,
        instance_id: &'x InstanceId,
        instance: &'x ItipSnapshot<'x>,
        old_instance: &'x ItipSnapshot<'x>,
    ) -> Result<(), ItipError> {
        let answers = match (instance.local_attendee(), old_instance.local_attendee()) {
            (Some(attendee), Some(old_attendee)) if attendee.email == old_attendee.email => {
                Some((attendee, old_attendee))
            }
            (None, None) => None,
            _ => return Err(ItipError::CannotModifyAddress),
        };

        let name_counts = LazyCell::new(|| {
            NameCounts::new(
                &instance.comp.component_type,
                &old_instance.entries,
                &instance.entries,
            )
        });
        let mut has_progress = false;

        for entry in instance.entries_missing_in(old_instance) {
            match (entry.name, &entry.value) {
                (ICalendarProperty::Exdate, ItipEntryValue::DateTime(date))
                    if instance_id == &InstanceId::Main =>
                {
                    self.decline_date(instance_id, old_instance, date);
                }
                (name, _) if instance.allows_attendee_change(name) => {
                    has_progress = has_progress || instance.is_progress(name);
                }
                (name, _) => {
                    if name_counts.is_added(name) {
                        return Err(ItipError::CannotModifyProperty(name.clone()));
                    }
                }
            }
        }

        if let Some((attendee, old_attendee)) = answers
            && attendee.expects_reply()
            && (attendee.part_stat != old_attendee.part_stat
                || attendee.force_send.is_some()
                || has_progress)
        {
            self.reply_instance(
                instance_id,
                instance,
                attendee,
                &old_instance.known_delegates(old_attendee, attendee),
                Some(old_instance.comp),
            );
        }

        for entry in old_instance.entries_missing_in(instance) {
            if !instance.allows_attendee_change(entry.name) && name_counts.is_removed(entry.name) {
                return Err(ItipError::CannotModifyProperty(entry.name.clone()));
            }
        }

        Ok(())
    }

    fn add_instance(
        &mut self,
        instance_id: &InstanceId,
        instance: &'x ItipSnapshot<'x>,
    ) -> Result<(), ItipError> {
        let attendee = instance
            .local_attendee()
            .filter(|_| instance_id != &InstanceId::Main)
            .ok_or(ItipError::CannotModifyInstance)?;
        let known = match instance_id {
            InstanceId::Recurrence(recurrence_id) => self.old_itip.occurrence_source(recurrence_id),
            InstanceId::Main => None,
        }
        .map(|series| {
            series
                .local_attendee()
                .map(|known| (series, known))
                .ok_or(ItipError::CannotModifyAddress)
        })
        .transpose()?;
        if attendee.expects_reply() && !self.has_series_answer(instance_id, instance, attendee) {
            let known_delegates = known
                .filter(|(_, known)| known.email == attendee.email)
                .map(|(series, known)| series.known_delegates(known, attendee))
                .unwrap_or_default();
            self.reply_instance(
                instance_id,
                instance,
                attendee,
                &known_delegates,
                self.old_itip.main_instance().map(|main| main.comp),
            );
        }
        Ok(())
    }

    fn has_series_answer(
        &self,
        instance_id: &InstanceId,
        instance: &ItipSnapshot<'x>,
        attendee: &Attendee<'_>,
    ) -> bool {
        let InstanceId::Recurrence(recurrence_id) = instance_id else {
            return false;
        };
        if recurrence_id.this_and_future
            || attendee.force_send.is_some()
            || attendee.is_delegated()
            || self.old_exclusions.contains(&recurrence_id.date)
        {
            return false;
        }
        self.itip
            .occurrence_source(recurrence_id)
            .is_some_and(|series| {
                series.local_attendee().is_some_and(|known| {
                    known.expects_reply()
                        && known.email == attendee.email
                        && known.answer() == attendee.answer()
                }) && !instance
                    .entries_missing_in(series)
                    .any(|entry| instance.is_progress(entry.name))
            })
    }

    fn remove_instance(
        &mut self,
        instance_id: &'x InstanceId,
        old_instance: &'x ItipSnapshot<'x>,
        source: Option<&'x ItipSnapshot<'x>>,
    ) -> Result<(), ItipError> {
        let old_attendee = old_instance
            .local_attendee()
            .filter(|_| instance_id != &InstanceId::Main)
            .ok_or(ItipError::CannotModifyInstance)?;
        let source = source.and_then(|source| {
            source
                .local_attendee()
                .filter(|attendee| attendee.email == old_attendee.email)
                .map(|attendee| (source, attendee))
        });
        let component = match source {
            Some((source, attendee)) => {
                if !old_attendee.expects_reply() || old_attendee.answer() == attendee.answer() {
                    return Ok(());
                }
                self.record_answer(AnswerScope::Removed(instance_id.clone()), attendee.answer());
                self.from = Some(&attendee.email.email);
                self.series_answer(old_instance, source, attendee)
            }
            None => {
                let Some(component) = self.decline(instance_id, old_instance) else {
                    return Ok(());
                };
                self.record_answer(
                    AnswerScope::Removed(instance_id.clone()),
                    &ICalendarParticipationStatus::Declined,
                );
                component
            }
        };
        self.message.add_itip_component(component);
        self.instances.push(instance_id.clone());
        Ok(())
    }

    fn series_answer(
        &self,
        old_instance: &ItipSnapshot<'_>,
        source: &ItipSnapshot<'_>,
        attendee: &Attendee<'_>,
    ) -> ICalendarComponent {
        let export = |instance: &ItipSnapshot<'_>, entry_ids| {
            instance.comp.export_itip(
                self.itip.uid,
                self.dt_stamp,
                old_instance.sequence.unwrap_or_default(),
                ItipExportAs::Attendee(entry_ids),
                None,
            )
        };
        let mut component = export(old_instance, Vec::new());
        component
            .entries
            .retain(|entry| entry.name != ICalendarProperty::Comment);
        component.entries.extend(
            export(source, vec![attendee.entry_id])
                .entries
                .into_iter()
                .filter(|entry| entry.name == ICalendarProperty::Attendee),
        );
        component
    }

    fn decline_date(
        &mut self,
        instance_id: &'x InstanceId,
        old_instance: &'x ItipSnapshot<'x>,
        date: &ItipDateTime<'_>,
    ) {
        if let Some(mut component) = self.decline(instance_id, old_instance) {
            component
                .entries
                .push(date.to_entry(ICalendarProperty::RecurrenceId));
            let instance_id = InstanceId::Recurrence(RecurrenceId {
                entry_id: 0,
                date: date.timestamp,
                this_and_future: false,
            });
            self.record_answer(
                AnswerScope::Removed(instance_id.clone()),
                &ICalendarParticipationStatus::Declined,
            );
            self.message.add_itip_component(component);
            self.instances.push(instance_id);
        }
    }

    fn record_answer(&mut self, scope: AnswerScope, part_stat: &'x ICalendarParticipationStatus) {
        if self
            .answer
            .as_ref()
            .is_none_or(|(answered, _)| scope < *answered)
        {
            self.answer = Some((scope, part_stat));
        }
    }

    fn decline(
        &mut self,
        instance_id: &'x InstanceId,
        old_instance: &'x ItipSnapshot<'x>,
    ) -> Option<ICalendarComponent> {
        let (component, attendee) = self.old_itip.decline(
            instance_id,
            old_instance,
            self.dt_stamp,
            &mut self.recipients,
            Unanswered::Decline,
        )?;
        self.from = Some(&attendee.email);
        Some(component)
    }

    fn reply_instance(
        &mut self,
        instance_id: &InstanceId,
        instance: &'x ItipSnapshot<'x>,
        attendee: &'x Attendee<'x>,
        known_delegates: &AHashSet<&str>,
        old_component: Option<&ICalendarComponent>,
    ) {
        let mut entry_ids = vec![attendee.entry_id];
        for external_attendee in instance.external_attendees() {
            let email = external_attendee.email.email.as_str();
            if external_attendee.is_delegated_from(attendee) {
                if external_attendee.send_invite_messages() && !known_delegates.contains(email) {
                    self.new_delegates.insert(email);
                }
            } else if external_attendee.is_delegated_to(attendee) {
                if external_attendee.send_update_messages() {
                    self.recipients.insert(email);
                }
            } else {
                continue;
            }
            entry_ids.push(external_attendee.entry_id);
        }

        let mut component = instance.comp.export_itip(
            self.itip.uid,
            self.dt_stamp,
            instance.sequence.unwrap_or_default(),
            ItipExportAs::Attendee(entry_ids),
            None,
        );
        component.drop_unchanged_comments(old_component, instance.comp);
        self.message.add_itip_component(component);
        self.from = Some(&attendee.email.email);
        if let Some(part_stat) = attendee.part_stat {
            self.record_answer(AnswerScope::Kept(instance_id.clone()), part_stat);
        }
        self.instances.push(instance_id.clone());
    }

    fn into_messages(
        mut self,
        new_ical: &ICalendar,
    ) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        let from = self.from.ok_or(ItipError::NothingToSend)?;
        self.recipients.insert(&self.itip.organizer.email.email);
        self.message.add_itip_timezones(new_ical);
        self.instances.sort_unstable();
        self.instances.dedup();

        let mut messages = vec![ItipMessage {
            from: from.to_string(),
            from_organizer: false,
            to: self.recipients.into_iter().map(str::to_string).collect(),
            summary: ItipSummary::Rsvp {
                part_stat: self.answer.map_or(
                    ICalendarParticipationStatus::NeedsAction,
                    |(_, part_stat)| part_stat.clone(),
                ),
                current: self.itip.build_reply_summary(
                    &self.instances,
                    Some(&self.itip.organizer),
                    &self.message,
                ),
            },
            message: self.message,
        }];

        if !self.new_delegates.is_empty()
            && let Ok(requests) = self.itip.request_full(new_ical, None, true)
        {
            let delegates = self
                .new_delegates
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>();
            messages.extend(requests.into_iter().map(|request| ItipMessage {
                from: from.to_string(),
                from_organizer: false,
                to: delegates.clone(),
                ..request
            }));
        }

        Ok(messages)
    }
}

impl<'x> Attendee<'x> {
    pub(super) fn answer(&self) -> &'x ICalendarParticipationStatus {
        self.part_stat
            .unwrap_or(&ICalendarParticipationStatus::NeedsAction)
    }

    fn is_named_by(&self, delegator: &Attendee<'_>) -> bool {
        delegator
            .delegated_to
            .iter()
            .any(|delegate| delegate.email == self.email.email)
    }

    fn is_delegated(&self) -> bool {
        self.part_stat == Some(&ICalendarParticipationStatus::Delegated)
            || !self.delegated_from.is_empty()
            || !self.delegated_to.is_empty()
    }
}

impl ItipSnapshot<'_> {
    fn known_delegates(&self, known: &Attendee<'_>, updated: &Attendee<'_>) -> AHashSet<&str> {
        self.external_attendees()
            .filter(|delegate| {
                delegate.is_delegated_from(known)
                    && (delegate.is_named_by(known) || !delegate.is_named_by(updated))
            })
            .map(|delegate| delegate.email.email.as_str())
            .collect()
    }

    fn excluded_dates(&self) -> impl Iterator<Item = i64> {
        self.entries
            .iter()
            .filter_map(|entry| match (entry.name, &entry.value) {
                (ICalendarProperty::Exdate, ItipEntryValue::DateTime(date)) => Some(date.timestamp),
                _ => None,
            })
    }

    fn is_progress(&self, property: &ICalendarProperty) -> bool {
        self.comp.component_type == ICalendarComponentType::VTodo
            && matches!(
                property,
                ICalendarProperty::Status
                    | ICalendarProperty::PercentComplete
                    | ICalendarProperty::Completed
            )
    }

    fn allows_attendee_change(&self, property: &ICalendarProperty) -> bool {
        match self.comp.component_type {
            ICalendarComponentType::VEvent | ICalendarComponentType::VJournal => {
                matches!(
                    property,
                    ICalendarProperty::Exdate
                        | ICalendarProperty::Summary
                        | ICalendarProperty::Description
                        | ICalendarProperty::Comment
                        | ICalendarProperty::Priority
                )
            }
            ICalendarComponentType::VTodo => matches!(
                property,
                ICalendarProperty::Exdate
                    | ICalendarProperty::Summary
                    | ICalendarProperty::Description
                    | ICalendarProperty::Status
                    | ICalendarProperty::PercentComplete
                    | ICalendarProperty::Completed
                    | ICalendarProperty::Comment
                    | ICalendarProperty::Priority
            ),
            _ => false,
        }
    }
}

impl ReplyComments for ICalendarComponent {
    fn drop_unchanged_comments(&mut self, old: Option<&Self>, new: &Self) {
        if old.is_some_and(|old| old.comments().eq(new.comments())) {
            self.entries
                .retain(|entry| entry.name != ICalendarProperty::Comment);
        }
    }

    fn comments(&self) -> impl Iterator<Item = &[ICalendarValue]> {
        self.entries
            .iter()
            .filter(|entry| entry.name == ICalendarProperty::Comment)
            .map(|entry| entry.values.as_slice())
    }
}

pub(crate) struct OrganizerSequences(Vec<(u16, Option<i64>)>);

impl OrganizerSequences {
    pub(crate) fn of(old_itip: &ItipSnapshots<'_>, new_itip: &ItipSnapshots<'_>) -> Self {
        OrganizerSequences(
            new_itip
                .components
                .iter()
                .filter_map(|(instance_id, instance)| {
                    let sequence = match (old_itip.components.get(instance_id), instance_id) {
                        (Some(old_instance), _) => old_instance.sequence,
                        (None, InstanceId::Recurrence(recurrence_id)) => {
                            old_itip.occurrence_source(recurrence_id)?.sequence
                        }
                        (None, InstanceId::Main) => return None,
                    };
                    (sequence.unwrap_or_default() != instance.sequence.unwrap_or_default())
                        .then_some((instance.comp_id, sequence))
                })
                .collect(),
        )
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn restore(self, ical: &mut ICalendar) {
        for (comp_id, sequence) in self.0 {
            let Some(component) = ical.components.get_mut(usize::from(comp_id)) else {
                continue;
            };
            match sequence {
                Some(sequence) => match component.property_mut(&ICalendarProperty::Sequence) {
                    Some(entry) => entry.values = [ICalendarValue::Integer(sequence)].into(),
                    None => component.add_sequence(sequence),
                },
                None => component
                    .entries
                    .retain(|entry| entry.name != ICalendarProperty::Sequence),
            }
        }
    }
}

struct NameCounts<'x> {
    old: AHashMap<&'x ICalendarProperty, usize>,
    new: AHashMap<&'x ICalendarProperty, usize>,
    duration_slot: &'static ICalendarProperty,
}

impl<'x> NameCounts<'x> {
    fn new(
        component_type: &ICalendarComponentType,
        old: &ItipEntries<'x>,
        new: &ItipEntries<'x>,
    ) -> Self {
        let duration_slot = match component_type {
            ICalendarComponentType::VEvent => &ICalendarProperty::Dtend,
            ICalendarComponentType::VTodo => &ICalendarProperty::Due,
            _ => &ICalendarProperty::Duration,
        };
        NameCounts {
            old: Self::count(old, duration_slot),
            new: Self::count(new, duration_slot),
            duration_slot,
        }
    }

    fn count(
        entries: &ItipEntries<'x>,
        duration_slot: &'static ICalendarProperty,
    ) -> AHashMap<&'x ICalendarProperty, usize> {
        let mut counts = AHashMap::with_capacity(entries.len());
        for entry in entries.iter().filter(|entry| !entry.value.is_derived()) {
            *counts
                .entry(Self::slot(entry.name, duration_slot))
                .or_insert(0) += 1;
        }
        counts
    }

    fn slot<'y>(
        name: &'y ICalendarProperty,
        duration_slot: &'static ICalendarProperty,
    ) -> &'y ICalendarProperty {
        if matches!(name, ICalendarProperty::Duration) {
            duration_slot
        } else {
            name
        }
    }

    fn get(counts: &AHashMap<&ICalendarProperty, usize>, name: &ICalendarProperty) -> usize {
        counts.get(name).copied().unwrap_or(0)
    }

    fn is_added(&self, name: &ICalendarProperty) -> bool {
        let slot = Self::slot(name, self.duration_slot);
        Self::get(&self.new, slot) > Self::get(&self.old, slot)
    }

    fn is_removed(&self, name: &ICalendarProperty) -> bool {
        let slot = Self::slot(name, self.duration_slot);
        Self::get(&self.old, slot) > Self::get(&self.new, slot)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/scheduling/attendee/tests.rs"]
mod tests;
