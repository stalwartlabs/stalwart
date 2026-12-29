/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{
    ItipError, ItipSnapshot, ItipSnapshots,
    inbound::{MergeResult, change::EntryChange},
};
use ahash::AHashSet;
use calcard::icalendar::{ICalendarParameterName, ICalendarParticipationStatus};

const DELEGATOR_PARAMETERS: [ICalendarParameterName; 2] = [
    ICalendarParameterName::Partstat,
    ICalendarParameterName::DelegatedTo,
];
const DELEGATE_PARAMETERS: [ICalendarParameterName; 3] = [
    ICalendarParameterName::DelegatedFrom,
    ICalendarParameterName::Rsvp,
    ICalendarParameterName::Role,
];

impl ItipSnapshots<'_> {
    pub(super) fn delegated_request(
        &self,
        itip_snapshots: &ItipSnapshots<'_>,
        sender: &str,
    ) -> Result<MergeResult, ItipError> {
        if itip_snapshots.components.len() != self.components.len() {
            return Err(ItipError::SenderIsNotOrganizer);
        }
        let mut merge_actions = Vec::new();
        let mut emails = AHashSet::new();
        for (instance_id, itip_snapshot) in &itip_snapshots.components {
            let Some(snapshot) = self.components.get(instance_id) else {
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
                || !itip_snapshot.has_same_entries(snapshot)
                || !snapshot.has_attendees_of(itip_snapshot, &mut emails)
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
}

impl ItipSnapshot<'_> {
    fn has_attendees_of<'s>(
        &'s self,
        itip_snapshot: &ItipSnapshot<'_>,
        emails: &mut AHashSet<&'s str>,
    ) -> bool {
        emails.clear();
        emails.extend(
            self.attendees
                .iter()
                .map(|attendee| attendee.email.email.as_str()),
        );
        emails.len() == self.attendees.len()
            && itip_snapshot
                .attendees
                .iter()
                .all(|attendee| emails.remove(attendee.email.email.as_str()))
            && emails.is_empty()
    }
}
