/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar::compare::ComparisonScope,
    scheduling::{
        InstanceId, ItipError, ItipMessage, ItipSnapshot, ItipSnapshots, sender::AnnouncedUpdates,
    },
};
use calcard::icalendar::ICalendar;
use diff::OrganizerDiff;
use plan::RecipientPlan;

mod diff;
mod exclusion;
mod partial;
mod plan;
mod request;
mod zone;

pub(crate) struct SequenceIncrement<'x> {
    previous: &'x ItipSnapshots<'x>,
    component_ids: &'x mut Vec<u16>,
}

struct OrganizerUpdate<'x> {
    ical: &'x ICalendar,
    old_ical: &'x ICalendar,
    itip: &'x ItipSnapshots<'x>,
    old_itip: &'x ItipSnapshots<'x>,
    announces_every_sequence: bool,
}

impl SequenceIncrement<'_> {
    fn sequence(&self, instance_id: &InstanceId, instance: &ItipSnapshot<'_>) -> i64 {
        let sequence = instance.sequence.unwrap_or_default();
        let previous = self
            .previous
            .components
            .get(instance_id)
            .or_else(|| self.previous.main_instance())
            .and_then(|previous| previous.sequence)
            .unwrap_or_default();
        if sequence > previous {
            sequence
        } else {
            sequence + 1
        }
    }

    fn increment(&mut self, instance_id: &InstanceId, instance: &ItipSnapshot<'_>) -> i64 {
        let sequence = self.sequence(instance_id, instance);
        if sequence != instance.sequence.unwrap_or_default() {
            self.component_ids.push(instance.comp_id);
        }
        sequence
    }
}

impl ItipSnapshot<'_> {
    fn next_sequence(
        &self,
        instance_id: &InstanceId,
        increment: Option<&mut SequenceIncrement<'_>>,
    ) -> i64 {
        match increment {
            Some(increment) => increment.increment(instance_id, self),
            None => self.sequence.unwrap_or_default(),
        }
    }

    fn update_recipients(&self) -> impl Iterator<Item = &str> {
        self.attendees
            .iter()
            .filter(|attendee| attendee.send_update_messages())
            .map(|attendee| attendee.email.email.as_str())
    }
}

impl OrganizerUpdate<'_> {
    fn has_unlisted_changes(
        &self,
        instance: &ItipSnapshot<'_>,
        old_instance: &ItipSnapshot<'_>,
        scope: ComparisonScope,
    ) -> bool {
        self.announces_every_sequence
            && !scope.component_eq(
                self.ical,
                u32::from(instance.comp_id),
                self.old_ical,
                u32::from(old_instance.comp_id),
            )
    }
}

impl ItipSnapshots<'_> {
    pub(crate) fn organizer_update(
        self,
        new_ical: &ICalendar,
        old_ical: &ICalendar,
        old_itip: ItipSnapshots<'_>,
        updates: AnnouncedUpdates,
        increment_sequences: &mut Vec<u16>,
    ) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        let update = OrganizerUpdate {
            ical: new_ical,
            old_ical,
            itip: &self,
            old_itip: &old_itip,
            announces_every_sequence: updates == AnnouncedUpdates::EverySequence
                && self.raises_sequence(&old_itip),
        };
        let diff = OrganizerDiff::between(&update)?;
        let plan = RecipientPlan::from(diff.changes.as_slice());
        let mut increment = diff.increments_sequence.then_some(SequenceIncrement {
            previous: &old_itip,
            component_ids: &mut *increment_sequences,
        });

        let mut messages = Vec::new();
        if !plan.full.is_empty() {
            let recipients = diff.is_targeted().then_some(&plan.full);
            match update.full_request(recipients, increment.as_mut()) {
                Ok(requests) => messages = requests,
                Err(err) if plan.partial.is_empty() => return Err(err),
                Err(_) => {}
            }
        }
        messages.extend(update.partial_updates(plan.partial, increment.as_mut()));
        if plan.full.is_empty() {
            messages.extend(update.exclusion_cancel(
                &diff.exclusions,
                &diff.exclusion_recipients,
                increment.as_mut(),
            ));
        }

        if messages.is_empty() {
            return Err(ItipError::NothingToSend);
        }

        increment_sequences.sort_unstable();
        increment_sequences.dedup();

        Ok(messages)
    }

    fn raises_sequence(&self, previous: &ItipSnapshots<'_>) -> bool {
        self.components.iter().any(|(instance_id, instance)| {
            previous
                .components
                .get(instance_id)
                .or_else(|| previous.main_instance())
                .is_none_or(|previous| {
                    instance.sequence.unwrap_or_default() > previous.sequence.unwrap_or_default()
                })
        })
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/scheduling/organizer/tests.rs"]
mod tests;
