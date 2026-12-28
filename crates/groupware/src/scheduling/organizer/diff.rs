/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::OrganizerUpdate;
use crate::{
    calendar::compare::ComparisonScope,
    scheduling::{
        Attendee, Email, InstanceId, ItipDateTime, ItipEntry, ItipEntryValue, ItipError,
        ItipSnapshot, ScheduleTime,
    },
};
use ahash::AHashSet;
use calcard::icalendar::{ICalendarProperty, ICalendarStatus};

#[derive(Debug, Default)]
pub(super) struct OrganizerDiff<'x> {
    pub(super) changes: Vec<InstanceChange<'x>>,
    pub(super) exclusions: Vec<&'x ItipDateTime<'x>>,
    pub(super) exclusion_recipients: Vec<&'x str>,
    pub(super) increments_sequence: bool,
    main_changed: bool,
    resends_unchanged: bool,
}

#[derive(Debug)]
pub(super) struct InstanceChange<'x> {
    pub(super) instance_id: &'x InstanceId,
    pub(super) email: &'x str,
    pub(super) notice: Notice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Notice {
    Request,
    Cancel,
}

impl<'x> OrganizerDiff<'x> {
    pub(super) fn between(update: &OrganizerUpdate<'x>) -> Result<Self, ItipError> {
        let mut diff = OrganizerDiff::default();

        for (instance_id, instance) in &update.itip.components {
            if let Some(old_instance) = update.old_itip.components.get(instance_id) {
                diff.compare_instance(update, instance_id, instance, old_instance);
            } else if instance_id != &InstanceId::Main {
                diff.add_instance(instance_id, instance);
            } else {
                return Err(ItipError::CannotModifyInstance);
            }
        }

        let mut cancelled_dates = AHashSet::new();
        for (instance_id, old_instance) in &update.old_itip.components {
            if !update.itip.components.contains_key(instance_id) {
                let InstanceId::Recurrence(recurrence_id) = instance_id else {
                    return Err(ItipError::CannotModifyInstance);
                };
                diff.notify(
                    instance_id,
                    old_instance.update_recipients(),
                    Notice::Cancel,
                );
                diff.increments_sequence = true;
                cancelled_dates.insert(recurrence_id.date);
            }
        }
        diff.exclusions
            .retain(|date| !cancelled_dates.contains(&date.timestamp));

        if update.announces_every_sequence && !diff.main_changed && !diff.only_cancels() {
            diff.notify_others(update);
        }

        if diff.changes.is_empty() && diff.exclusions.is_empty() {
            Err(ItipError::NothingToSend)
        } else {
            Ok(diff)
        }
    }

    pub(super) fn is_targeted(&self) -> bool {
        self.resends_unchanged && !self.main_changed
    }

    fn compare_instance(
        &mut self,
        update: &OrganizerUpdate<'x>,
        instance_id: &'x InstanceId,
        instance: &'x ItipSnapshot<'x>,
        old_instance: &'x ItipSnapshot<'x>,
    ) {
        let is_main = instance_id == &InstanceId::Main;
        let changed_attendees =
            !instance.has_same_attendees(old_instance, &update.itip.organizer.email);
        let has_other_zone = instance.has_other_zone(instance_id, old_instance);
        if !changed_attendees && !has_other_zone && instance.has_same_entries(old_instance) {
            self.resend_instance(update, instance_id, instance, old_instance);
            return;
        }

        self.main_changed |= is_main;
        self.increments_sequence = self.increments_sequence
            || changed_attendees
            || has_other_zone
            || instance
                .entries_missing_in(old_instance)
                .chain(old_instance.entries_missing_in(instance))
                .any(ItipEntry::raises_sequence);

        if changed_attendees {
            let attendees = instance
                .external_attendees()
                .map(|attendee| attendee.email.email.as_str())
                .collect::<AHashSet<_>>();
            self.notify(
                instance_id,
                old_instance
                    .external_attendees()
                    .filter(|attendee| attendee.send_update_messages())
                    .map(|attendee| attendee.email.email.as_str())
                    .filter(|email| !attendees.contains(email)),
                Notice::Cancel,
            );
        } else if is_main
            && !has_other_zone
            && let Some(exclusions) = instance.added_exclusions(old_instance)
            && !update.has_unlisted_changes(
                instance,
                old_instance,
                ComparisonScope::SchedulingDataWithoutExclusions,
            )
        {
            self.exclusions = exclusions;
            self.exclusion_recipients
                .extend(instance.update_recipients());
            self.exclusion_recipients.sort_unstable();
            self.exclusion_recipients.dedup();
            return;
        }

        self.increments_sequence =
            self.increments_sequence || instance.attendees.iter().any(Attendee::forces_request);
        self.notify(instance_id, instance.update_recipients(), Notice::Request);
    }

    fn resend_instance(
        &mut self,
        update: &OrganizerUpdate<'x>,
        instance_id: &'x InstanceId,
        instance: &'x ItipSnapshot<'x>,
        old_instance: &'x ItipSnapshot<'x>,
    ) {
        let is_changed =
            update.has_unlisted_changes(instance, old_instance, ComparisonScope::SchedulingData);
        self.main_changed |= is_changed && instance_id == &InstanceId::Main;

        let num_changes = self.changes.len();
        self.notify(
            instance_id,
            instance
                .attendees
                .iter()
                .filter(|attendee| {
                    attendee.forces_request() || (is_changed && attendee.send_update_messages())
                })
                .map(|attendee| attendee.email.email.as_str()),
            Notice::Request,
        );
        if self.changes.len() != num_changes {
            self.increments_sequence = true;
            self.resends_unchanged = true;
        }
    }

    fn add_instance(&mut self, instance_id: &'x InstanceId, instance: &'x ItipSnapshot<'x>) {
        let notice = if matches!(instance.comp.status(), Some(ICalendarStatus::Cancelled)) {
            Notice::Cancel
        } else {
            Notice::Request
        };
        self.notify(instance_id, instance.update_recipients(), notice);
        self.increments_sequence = true;
    }

    fn notify_others(&mut self, update: &OrganizerUpdate<'x>) {
        let notified = self
            .changes
            .iter()
            .map(|change| change.email)
            .collect::<AHashSet<_>>();
        for (instance_id, instance) in &update.itip.components {
            self.notify(
                instance_id,
                instance
                    .update_recipients()
                    .filter(|email| !notified.contains(email)),
                Notice::Request,
            );
        }
        self.resends_unchanged = true;
    }

    fn notify(
        &mut self,
        instance_id: &'x InstanceId,
        recipients: impl Iterator<Item = &'x str>,
        notice: Notice,
    ) {
        self.changes.extend(recipients.map(|email| InstanceChange {
            instance_id,
            email,
            notice,
        }));
    }

    fn only_cancels(&self) -> bool {
        !self.changes.is_empty()
            && self
                .changes
                .iter()
                .all(|change| change.notice == Notice::Cancel)
    }
}

impl<'x> ItipSnapshot<'x> {
    fn has_same_attendees(&self, old: &ItipSnapshot<'_>, organizer: &Email) -> bool {
        self.attendees == old.attendees
            || (self.is_owned_by(organizer)
                && old.is_owned_by(organizer)
                && self.lists_attendees_of(old, organizer)
                && old.lists_attendees_of(self, organizer))
    }

    fn is_owned_by(&self, organizer: &Email) -> bool {
        self.comp.organizer_is_owner()
            || self
                .attendees
                .iter()
                .any(|attendee| attendee.is_owner && attendee.email == *organizer)
    }

    fn lists_attendees_of(&self, other: &ItipSnapshot<'_>, organizer: &Email) -> bool {
        other.attendees.iter().all(|attendee| {
            self.attendees.contains(attendee)
                || (attendee.email == *organizer
                    && self.attendees.contains(&Attendee {
                        is_owner: !attendee.is_owner,
                        ..attendee.clone()
                    }))
        })
    }

    fn added_exclusions(&'x self, old: &'x ItipSnapshot<'x>) -> Option<Vec<&'x ItipDateTime<'x>>> {
        if old.entries_missing_in(self).next().is_some() {
            return None;
        }
        self.entries_missing_in(old)
            .map(|entry| match (entry.name, &entry.value) {
                (ICalendarProperty::Exdate, ItipEntryValue::DateTime(date)) => Some(date),
                _ => None,
            })
            .collect()
    }
}

impl ItipEntry<'_> {
    fn raises_sequence(&self) -> bool {
        self.name.is_schedule_time()
            || matches!(
                self.name,
                ICalendarProperty::Status | ICalendarProperty::Location
            )
    }
}
