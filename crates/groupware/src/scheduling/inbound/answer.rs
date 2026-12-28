/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{Attendee, InstanceId, ItipSnapshot, ScheduleTime, busy_status::CdoStatus};
use calcard::{
    common::PartialDateTime,
    icalendar::{
        ICalendarComponentType, ICalendarEntry, ICalendarParameter, ICalendarParameterName,
        ICalendarParticipationStatus, ICalendarProperty,
    },
};

pub(crate) struct UpdatedInstance<'x> {
    update: &'x ItipSnapshot<'x>,
    answers: Vec<KeptAnswer<'x>>,
}

struct KeptAnswer<'x> {
    stored: &'x ItipSnapshot<'x>,
    attendee: &'x Attendee<'x>,
    updated: &'x Attendee<'x>,
}

impl<'x> UpdatedInstance<'x> {
    pub fn new(update: &'x ItipSnapshot<'x>) -> Self {
        UpdatedInstance {
            update,
            answers: Vec::new(),
        }
    }

    pub fn of_stored(
        update: &'x ItipSnapshot<'x>,
        stored: &'x ItipSnapshot<'x>,
        last_change: Option<i64>,
    ) -> Self {
        let mut updated = UpdatedInstance::new(update);
        if update.is_event_made_before(last_change) && stored.has_same_times(update) {
            updated.answers = stored.answers_missing_in(update).collect();
        }
        updated
    }

    pub fn of_occurrence(
        update: &'x ItipSnapshot<'x>,
        updated_series: Option<&ItipSnapshot<'_>>,
        series: &'x ItipSnapshot<'x>,
        instance_id: &InstanceId,
        last_change: Option<i64>,
    ) -> Option<Self> {
        if !update.is_event_made_before(last_change) || !update.is_unmoved_in(series, instance_id) {
            return None;
        }
        let answers = series
            .answers_missing_in(update)
            .filter(|answer| answer.is_repeated_from(updated_series))
            .collect::<Vec<_>>();
        (!answers.is_empty()).then_some(UpdatedInstance { update, answers })
    }

    pub fn of_answered_occurrence(
        update: &'x ItipSnapshot<'x>,
        series: &ItipSnapshot<'_>,
        stored: &'x ItipSnapshot<'x>,
        instance_id: &InstanceId,
        last_change: Option<i64>,
    ) -> Option<Self> {
        if !update.is_event_made_before(last_change) || !stored.is_unmoved_in(series, instance_id) {
            return None;
        }
        update
            .attendees
            .iter()
            .filter(|updated| updated.email.is_local)
            .any(|updated| {
                let on_series = series
                    .attendee_by_email(&updated.email.email)
                    .filter(|attendee| attendee.has_answered())
                    .unwrap_or(updated);
                stored
                    .attendee_by_email(&updated.email.email)
                    .is_some_and(|attendee| {
                        attendee.has_answered() && !attendee.has_answer_of(on_series)
                    })
            })
            .then(|| UpdatedInstance {
                update,
                answers: stored.answers_missing_in(update).collect(),
            })
    }

    pub fn entries(&self, is_copied: impl Fn(&ICalendarProperty) -> bool) -> Vec<ICalendarEntry> {
        let mut entries = self
            .update
            .comp
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| is_copied(&entry.name))
            .map(|(entry_id, entry)| {
                match self
                    .answers
                    .iter()
                    .find(|answer| usize::from(answer.updated.entry_id) == entry_id)
                {
                    Some(answer) => answer.apply_to(entry),
                    None => entry.clone(),
                }
            })
            .collect::<Vec<_>>();
        for answer in &self.answers {
            for delegate in answer.delegates_missing_in(self.update) {
                if !entries.contains(delegate) {
                    entries.push(delegate.clone());
                }
            }
        }
        if self.is_accepted() {
            CdoStatus::adopt_intended(&mut entries);
        }
        entries
    }

    pub fn new_instance_entries(&self) -> Vec<ICalendarEntry> {
        self.entries(CdoStatus::is_kept_on_new_instance)
    }

    fn is_accepted(&self) -> bool {
        self.update.local_attendee().is_some_and(|attendee| {
            self.answers
                .iter()
                .find(|answer| answer.updated.entry_id == attendee.entry_id)
                .map_or(attendee, |answer| answer.attendee)
                .answer()
                == &ICalendarParticipationStatus::Accepted
        })
    }
}

impl<'x> KeptAnswer<'x> {
    fn is_repeated_from(&self, updated_series: Option<&ItipSnapshot<'_>>) -> bool {
        !self.updated.has_answered()
            || updated_series.is_none_or(|series| {
                series
                    .attendee_by_email(&self.updated.email.email)
                    .is_some_and(|attendee| self.updated.has_answer_of(attendee))
            })
    }

    fn stored_entry(&self) -> Option<&'x ICalendarEntry> {
        self.stored
            .comp
            .entries
            .get(usize::from(self.attendee.entry_id))
    }

    fn apply_to(&self, entry: &ICalendarEntry) -> ICalendarEntry {
        let mut entry = entry.clone();
        let is_answer = |param: &ICalendarParameter| {
            matches!(
                param.name,
                ICalendarParameterName::Partstat | ICalendarParameterName::DelegatedTo
            )
        };
        entry.params.retain(|param| !is_answer(param));
        entry.params.extend(
            self.stored_entry()
                .into_iter()
                .flat_map(|stored| &stored.params)
                .filter(|param| is_answer(param))
                .cloned(),
        );
        entry
    }

    fn delegates_missing_in(
        &self,
        update: &ItipSnapshot<'_>,
    ) -> impl Iterator<Item = &'x ICalendarEntry> {
        let stored = self.stored;
        self.attendee
            .delegated_to
            .iter()
            .filter(|delegate| update.attendee_by_email(&delegate.email).is_none())
            .filter_map(|delegate| stored.attendee_by_email(&delegate.email))
            .filter_map(|delegate| stored.comp.entries.get(usize::from(delegate.entry_id)))
    }
}

impl Attendee<'_> {
    fn has_answered(&self) -> bool {
        self.answer() != &ICalendarParticipationStatus::NeedsAction
    }

    fn has_answer_of(&self, other: &Attendee<'_>) -> bool {
        self.answer() == other.answer() && self.delegated_to == other.delegated_to
    }
}

impl<'x> ItipSnapshot<'x> {
    fn is_event_made_before(&self, last_change: Option<i64>) -> bool {
        self.comp.component_type == ICalendarComponentType::VEvent
            && last_change.is_some_and(|last_change| {
                self.dtstamp
                    .and_then(PartialDateTime::to_timestamp)
                    .is_some_and(|made| made <= last_change)
            })
    }

    pub(super) fn has_same_times(&self, other: &ItipSnapshot<'_>) -> bool {
        self.entries_missing_in(other)
            .chain(other.entries_missing_in(self))
            .all(|entry| !entry.name.is_schedule_time())
    }

    fn is_unmoved_in(&self, series: &ItipSnapshot<'_>, instance_id: &InstanceId) -> bool {
        match instance_id {
            InstanceId::Main => false,
            InstanceId::Recurrence(recurrence_id) => {
                self.start_time()
                    .is_some_and(|time| time.start == recurrence_id.date)
                    && self.length() == series.length()
            }
        }
    }

    fn answers_missing_in<'y>(
        &'y self,
        update: &'y ItipSnapshot<'y>,
    ) -> impl Iterator<Item = KeptAnswer<'y>> {
        update
            .attendees
            .iter()
            .filter(|updated| updated.email.is_local)
            .filter_map(move |updated| {
                let attendee = self.attendee_by_email(&updated.email.email)?;
                (attendee.has_answered() && !attendee.has_answer_of(updated)).then_some(
                    KeptAnswer {
                        stored: self,
                        attendee,
                        updated,
                    },
                )
            })
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/groupware/src/scheduling/inbound/answer/tests.rs"]
mod tests;
