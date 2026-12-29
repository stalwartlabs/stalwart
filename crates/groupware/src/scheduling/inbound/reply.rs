/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{
    Attendee, InstanceId, ItipError, ItipSnapshots, RecurrenceId,
    inbound::{MergeActions, UninvitedReply, change::EntryChange},
    recipient::series::Series,
};
use ahash::AHashSet;
use calcard::icalendar::ICalendarMethod;
use std::cell::LazyCell;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReplyKind {
    Reply(UninvitedReply),
    Counter,
}

impl ReplyKind {
    pub fn method(self) -> &'static ICalendarMethod {
        match self {
            ReplyKind::Reply(_) => &ICalendarMethod::Reply,
            ReplyKind::Counter => &ICalendarMethod::Counter,
        }
    }

    pub fn is_full(self) -> bool {
        matches!(self, ReplyKind::Reply(_))
    }

    pub fn changes_part_stat(self, stored: &Attendee<'_>, reply: &Attendee<'_>) -> bool {
        stored.part_stat != reply.part_stat && (self.is_full() || reply.part_stat.is_some())
    }
}

impl MergeActions {
    pub(super) fn add_reply<'x, F: FnOnce() -> Series<'x>>(
        &mut self,
        series: &LazyCell<Series<'x>, F>,
        snapshots: &ItipSnapshots<'_>,
        itip_snapshots: &mut ItipSnapshots<'_>,
        sender: &str,
        kind: ReplyKind,
    ) -> Result<(), ItipError> {
        let unmatched = itip_snapshots.align_to(
            snapshots,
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
                if answered_id != instance_id && itip_snapshots.components.contains_key(answered_id)
                {
                    continue;
                }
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
                            for change in EntryChange::reply(
                                other,
                                None,
                                itip_snapshot,
                                updated_attendee,
                                kind,
                            )? {
                                self.copy_change(other.comp_id, change)?;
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
                                self.copy_change(other.comp_id, change)?;
                            }
                        }
                    }
                }
                for change in participation.into_iter().chain(EntryChange::todo_progress(
                    snapshot,
                    itip_snapshot,
                    kind,
                )) {
                    change.push_actions(snapshot.comp_id, &mut self.actions);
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
                    self.copy(components)?;
                }
            }
        }

        Ok(())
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
