/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    SizeWriter,
    scheduling::{
        InstanceId, ItipError, ItipMessage, ItipSnapshot, ItipSnapshots, ScheduleTime,
        busy_status::CdoStatus,
        recipient::{RecipientPolicy, series::Series},
    },
};
use ahash::AHashSet;
use align::RecurrenceForm;
use answer::UpdatedInstance;
use calcard::icalendar::{
    ICalendar, ICalendarComponent, ICalendarEntry, ICalendarMethod, ICalendarParameter,
    ICalendarParameterName, ICalendarProperty, ICalendarStatus, ICalendarValue,
};
use change::EntryChange;
use merge::ICalendarMerge;
use reply::ReplyKind;
use std::cell::LazyCell;

mod align;
pub(crate) mod answer;
mod change;
mod delegation;
mod instance;
pub mod merge;
mod reply;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninvitedReply {
    Merge,
    Refuse,
}

pub enum MergeResult {
    Actions(Vec<MergeAction>),
    Message(ItipMessage<ICalendar>),
    None,
}

pub struct InboundItip<'x> {
    pub ical: &'x ICalendar,
    pub snapshots: ItipSnapshots<'x>,
    pub itip: &'x ICalendar,
    pub itip_snapshots: ItipSnapshots<'x>,
    pub sender: String,
    pub last_change: Option<i64>,
    pub policy: RecipientPolicy,
    pub uninvited: UninvitedReply,
}

struct MergeActions {
    actions: Vec<MergeAction>,
    copy_budget: usize,
}

impl MergeActions {
    fn new(copy_budget: usize) -> Self {
        MergeActions {
            actions: Vec::new(),
            copy_budget,
        }
    }

    fn take(&mut self, size: usize) -> Result<(), ItipError> {
        self.copy_budget = self
            .copy_budget
            .checked_sub(size)
            .ok_or(ItipError::EventTooLarge)?;
        Ok(())
    }

    fn copy(&mut self, components: Vec<ICalendarComponent>) -> Result<(), ItipError> {
        self.take(components.iter().map(SizeWriter::ical_component).sum())?;
        self.actions.push(MergeAction::AddComponent { components });
        Ok(())
    }

    fn copy_change(&mut self, component_id: u16, change: EntryChange) -> Result<(), ItipError> {
        self.take(match &change {
            EntryChange::Parameters { add, .. } => add.iter().map(SizeWriter::ical_parameter).sum(),
            EntryChange::Entries { add, .. } => SizeWriter::ical_entries(add),
        })?;
        change.push_actions(component_id, &mut self.actions);
        Ok(())
    }

    fn replace(
        &mut self,
        component_id: u16,
        remove: AHashSet<ICalendarProperty>,
        add: Vec<ICalendarEntry>,
    ) {
        self.actions.push(MergeAction::RemoveEntries {
            component_id,
            entries: remove,
        });
        self.actions.push(MergeAction::AddEntries {
            component_id,
            entries: add,
        });
    }
}

impl From<MergeActions> for MergeResult {
    fn from(merge: MergeActions) -> Self {
        if merge.actions.is_empty() {
            MergeResult::None
        } else {
            MergeResult::Actions(merge.actions)
        }
    }
}

impl<'x> InboundItip<'x> {
    pub fn process(mut self) -> Result<MergeResult, ItipError> {
        if self.snapshots.organizer.email != self.itip_snapshots.organizer.email {
            return Err(ItipError::OrganizerMismatch);
        }

        let method = self.itip.itip_method()?;
        let is_from_organizer = self.snapshots.organizer.email.email == self.sender;
        let mut merge = MergeActions::new(self.policy.max_ical_size);

        if self.snapshots.organizer.email.is_local {
            if is_from_organizer {
                return Err(ItipError::OrganizerIsLocalAddress);
            }
            let kind = match method {
                ICalendarMethod::Reply => ReplyKind::Reply(self.uninvited),
                ICalendarMethod::Counter => ReplyKind::Counter,
                ICalendarMethod::Refresh => return self.refresh(),
                _ => return Err(ItipError::UnsupportedMethod(method.clone())),
            };
            self.reply(kind, &mut merge)?;
        } else {
            match method {
                ICalendarMethod::Request if !is_from_organizer => {
                    return self
                        .snapshots
                        .delegated_request(&self.itip_snapshots, &self.sender);
                }
                ICalendarMethod::Add | ICalendarMethod::Cancel if !is_from_organizer => {
                    return Err(ItipError::SenderIsNotOrganizer);
                }
                ICalendarMethod::Request => self.request(&mut merge)?,
                ICalendarMethod::Add => self.add(&mut merge)?,
                ICalendarMethod::Cancel => self.cancel(&mut merge)?,
                ICalendarMethod::Reply if self.is_from_delegate() => {
                    self.reply(ReplyKind::Reply(UninvitedReply::Refuse), &mut merge)?
                }
                _ => return Err(ItipError::UnsupportedMethod(method.clone())),
            }
        }

        Ok(merge.into())
    }

    fn is_from_delegate(&self) -> bool {
        self.itip_snapshots.components.values().any(|snapshot| {
            snapshot.external_attendees().any(|attendee| {
                attendee.email.email == self.sender
                    && attendee.delegated_from.iter().any(|from| from.is_local)
            })
        })
    }

    fn stored_main(&self) -> Option<&'x ICalendarComponent> {
        self.snapshots.main_instance().map(|main| main.comp)
    }

    fn refresh(self) -> Result<MergeResult, ItipError> {
        if !self
            .snapshots
            .components
            .values()
            .any(|instance| instance.attendee_by_email(&self.sender).is_some())
        {
            return Err(ItipError::SenderIsNotParticipant(self.sender));
        }
        let message = self
            .snapshots
            .request_full(self.ical, None, false)?
            .into_iter()
            .next()
            .ok_or(ItipError::NothingToSend)?;
        self.policy
            .split_messages(vec![ItipMessage {
                to: vec![self.sender],
                ..message
            }])?
            .into_iter()
            .next()
            .map(MergeResult::Message)
            .ok_or(ItipError::NothingToSend)
    }

    fn reply(&mut self, kind: ReplyKind, merge: &mut MergeActions) -> Result<(), ItipError> {
        let (ical, main, max_instances) =
            (self.ical, self.stored_main(), self.policy.max_instances);
        let series = LazyCell::new(|| Series::new(ical, main, max_instances));
        merge.add_reply(
            &series,
            &self.snapshots,
            &mut self.itip_snapshots,
            &self.sender,
            kind,
        )
    }

    fn request(&mut self, merge: &mut MergeActions) -> Result<(), ItipError> {
        let stored_main = self.stored_main();
        let itip_main = self.itip_snapshots.main_instance().map(|main| main.comp);
        let main = itip_main.or(stored_main);
        let source = if itip_main.is_some() {
            self.itip
        } else {
            self.ical
        };
        let max_instances = self.policy.max_instances;
        let series = LazyCell::new(|| Series::new(source, main, max_instances));

        for itip_snapshot in
            self.itip_snapshots
                .align_to(&self.snapshots, main, &ICalendarMethod::Request, || {
                    &*series
                })
        {
            merge.add_instance(
                self.ical,
                stored_main,
                itip_snapshot.comp,
                itip_snapshot.new_instance_entries(),
            )?;
        }

        let is_in_series = |instance_id: &InstanceId| {
            matches!(instance_id, InstanceId::Recurrence(recurrence_id)
                if series.has_occurrence(recurrence_id.date))
        };
        let is_update_of_dates = itip_main.is_none() && self.snapshots.is_guest_of_dates();
        let unmoved_series = self.snapshots.main_instance().filter(|stored| {
            self.itip_snapshots
                .main_instance()
                .is_none_or(|update| stored.has_same_times(update))
        });
        for (instance_id, itip_snapshot) in &self.itip_snapshots.components {
            if let Some(snapshot) = self.snapshots.components.get(instance_id) {
                if itip_snapshot.sequence.unwrap_or_default()
                    < snapshot.sequence.unwrap_or_default()
                {
                    return Err(ItipError::OutOfSequence);
                }
                let changed_entries = snapshot.entries_changed_by(itip_snapshot);
                let entries = UpdatedInstance::of_stored(itip_snapshot, snapshot, self.last_change)
                    .entries(|name| changed_entries.contains(name));
                merge.replace(snapshot.comp_id, changed_entries, entries);
            } else {
                if is_update_of_dates
                    && itip_snapshot.is_declined()
                    && matches!(instance_id, InstanceId::Recurrence(recurrence_id)
                        if series.is_exdate(recurrence_id.date))
                {
                    continue;
                }
                let mut entries = unmoved_series
                    .and_then(|series| self.answered_occurrence(series, instance_id, itip_snapshot))
                    .filter(|_| is_in_series(instance_id))
                    .unwrap_or_else(|| UpdatedInstance::new(itip_snapshot))
                    .new_instance_entries();
                if let InstanceId::Recurrence(recurrence_id) = instance_id
                    && let Some(main) = main
                    && let Some(entry) = itip_snapshot.recurrence_entry(recurrence_id)
                    && entry.is_zoned()
                    && !entry.has_form_of(main)
                    && itip_snapshot.has_known_recurrence_zone(entry)
                    && let Some(aligned) = series.recurrence_id(entry, recurrence_id.date)
                    && let Some(entry) = entries
                        .iter_mut()
                        .find(|entry| entry.name == ICalendarProperty::RecurrenceId)
                {
                    *entry = aligned;
                }
                merge.add_instance(
                    self.ical,
                    self.snapshots.alarm_source(instance_id),
                    itip_snapshot.comp,
                    entries,
                )?;
            }
        }

        if let Some(itip_main) = self.itip_snapshots.main_instance() {
            let sequence = itip_main.sequence.unwrap_or_default();
            for (instance_id, snapshot) in &self.snapshots.components {
                if snapshot.sequence.unwrap_or_default() > sequence
                    || self.itip_snapshots.components.contains_key(instance_id)
                {
                    continue;
                }
                let answered = unmoved_series
                    .and_then(|series| {
                        UpdatedInstance::of_answered_occurrence(
                            itip_main,
                            series,
                            snapshot,
                            instance_id,
                            self.last_change,
                        )
                    })
                    .filter(|_| is_in_series(instance_id));
                if let Some(answered) = answered {
                    let mut changed_entries = snapshot.entries_changed_by(itip_main);
                    changed_entries.retain(|name| !name.is_schedule_time());
                    let entries = answered.entries(|name| changed_entries.contains(name));
                    merge.take(SizeWriter::ical_entries(&entries))?;
                    merge.replace(snapshot.comp_id, changed_entries, entries);
                } else {
                    merge.actions.push(MergeAction::RemoveComponent {
                        component_id: snapshot.comp_id,
                    });
                }
            }
            Ok(())
        } else {
            self.restore_invited_dates(|| &*series, merge)
        }
    }

    fn restore_invited_dates<'y>(
        &self,
        stored_series: impl FnOnce() -> &'y Series<'y>,
        merge: &mut MergeActions,
    ) -> Result<(), ItipError> {
        let Some(main) = self
            .snapshots
            .main_instance()
            .filter(|_| self.snapshots.is_guest_of_dates())
        else {
            return Ok(());
        };
        let invited = self
            .itip_snapshots
            .components
            .iter()
            .filter(|(_, itip_snapshot)| {
                itip_snapshot.has_local_attendee() && !itip_snapshot.is_declined()
            })
            .filter_map(|(instance_id, _)| match instance_id {
                InstanceId::Recurrence(recurrence_id) => Some(recurrence_id.date),
                InstanceId::Main => None,
            })
            .collect::<AHashSet<_>>();
        if let Some(exdates) = stored_series().exdates_without(&invited) {
            merge.take(SizeWriter::ical_entries(&exdates))?;
            merge.replace(
                main.comp_id,
                AHashSet::from_iter([ICalendarProperty::Exdate]),
                exdates,
            );
        }
        Ok(())
    }

    fn answered_occurrence<'y>(
        &'y self,
        series: &'y ItipSnapshot<'y>,
        instance_id: &InstanceId,
        itip_snapshot: &'y ItipSnapshot<'y>,
    ) -> Option<UpdatedInstance<'y>> {
        let InstanceId::Recurrence(recurrence_id) = instance_id else {
            return None;
        };
        self.snapshots
            .occurrence_source(recurrence_id)
            .filter(|source| source.comp_id == series.comp_id)
            .and_then(|series| {
                UpdatedInstance::of_occurrence(
                    itip_snapshot,
                    self.itip_snapshots.main_instance(),
                    series,
                    instance_id,
                    self.last_change,
                )
            })
    }

    fn add(&self, merge: &mut MergeActions) -> Result<(), ItipError> {
        for (instance_id, itip_snapshot) in &self.itip_snapshots.components {
            if !self.snapshots.components.contains_key(instance_id) {
                merge.add_instance(
                    self.ical,
                    self.snapshots.alarm_source(instance_id),
                    itip_snapshot.comp,
                    itip_snapshot.new_instance_entries(),
                )?;
            }
        }
        let series =
            LazyCell::new(|| Series::new(self.ical, self.stored_main(), self.policy.max_instances));
        self.restore_invited_dates(|| &*series, merge)
    }

    fn cancel(&mut self, merge: &mut MergeActions) -> Result<(), ItipError> {
        let (ical, main, max_instances) =
            (self.ical, self.stored_main(), self.policy.max_instances);
        let series = LazyCell::new(|| Series::new(ical, main, max_instances));

        merge.actions.extend(
            self.itip_snapshots
                .align_to(&self.snapshots, main, &ICalendarMethod::Cancel, || &*series)
                .iter()
                .map(|itip_snapshot| MergeAction::AddComponent {
                    components: vec![itip_snapshot.cancelled()],
                }),
        );
        for (instance_id, itip_snapshot) in &self.itip_snapshots.components {
            if let Some(snapshot) = self.snapshots.components.get(instance_id) {
                if itip_snapshot.sequence.unwrap_or_default()
                    < snapshot.sequence.unwrap_or_default()
                {
                    return Err(ItipError::OutOfSequence);
                }
                merge.replace(
                    snapshot.comp_id,
                    AHashSet::from_iter([
                        ICalendarProperty::Organizer,
                        ICalendarProperty::Attendee,
                        ICalendarProperty::Status,
                        ICalendarProperty::Sequence,
                    ]),
                    itip_snapshot.cancelled_participation(),
                );
            } else if let InstanceId::Recurrence(recurrence_id) = instance_id
                && let Some(source) = self.snapshots.occurrence_source(recurrence_id)
                && let Some(components) =
                    itip_snapshot.cancelled_occurrence(source, &series, recurrence_id)
            {
                merge.copy(components)?;
            } else {
                merge.actions.push(MergeAction::AddComponent {
                    components: vec![itip_snapshot.cancelled()],
                });
            }
        }

        if let Some(itip_main) = self
            .itip_snapshots
            .main_instance()
            .filter(|_| self.snapshots.main_instance().is_some())
        {
            let entries = itip_main.cancelled_participation();
            let entries_size = SizeWriter::ical_entries(&entries);
            for (instance_id, snapshot) in &self.snapshots.components {
                if !self.itip_snapshots.components.contains_key(instance_id) {
                    merge.take(entries_size)?;
                    merge.replace(
                        snapshot.comp_id,
                        AHashSet::from_iter([
                            ICalendarProperty::Organizer,
                            ICalendarProperty::Attendee,
                            ICalendarProperty::Status,
                        ]),
                        entries.clone(),
                    );
                }
            }
        }
        Ok(())
    }
}

impl ItipSnapshot<'_> {
    fn entries_changed_by(&self, itip_snapshot: &ItipSnapshot<'_>) -> AHashSet<ICalendarProperty> {
        let mut changed = itip_snapshot
            .entries
            .symmetric_difference(&self.entries)
            .map(|entry| entry.name.clone())
            .collect::<AHashSet<_>>();
        changed.extend(
            itip_snapshot
                .entries
                .iter()
                .filter(|entry| {
                    self.entries
                        .get(*entry)
                        .is_some_and(|stored| !entry.value.has_form_of(&stored.value))
                })
                .map(|entry| entry.name.clone()),
        );
        if changed.contains(&ICalendarProperty::Dtstart)
            || changed.contains(&ICalendarProperty::Dtend)
        {
            changed.insert(ICalendarProperty::Duration);
        }
        if itip_snapshot.attendees != self.attendees {
            changed.insert(ICalendarProperty::Attendee);
        }
        if itip_snapshot.dtstamp.is_some() && itip_snapshot.dtstamp != self.dtstamp {
            changed.insert(ICalendarProperty::Dtstamp);
        }
        changed.insert(ICalendarProperty::Sequence);
        changed.extend(CdoStatus::names(itip_snapshot.comp, self.comp).cloned());
        if !itip_snapshot
            .styled_descriptions()
            .eq(self.styled_descriptions())
        {
            changed.insert(ICalendarProperty::StyledDescription);
        }
        changed
    }

    fn styled_descriptions(&self) -> impl Iterator<Item = &ICalendarEntry> {
        self.comp
            .entries
            .iter()
            .filter(|entry| entry.name == ICalendarProperty::StyledDescription)
    }

    fn cancelled_participation(&self) -> Vec<ICalendarEntry> {
        self.comp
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
            .collect()
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/scheduling/inbound/tests.rs"]
mod tests;
