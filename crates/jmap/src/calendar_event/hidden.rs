/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    blob::embedded::{EmbeddedBlobIds, EventWithIgnoredGuests},
    calendar_event::{EventValue, JSCalendarEntries},
};
use calcard::{
    icalendar::ICalendar,
    jscalendar::{JSCalendar, JSCalendarProperty, import::ImportOptions},
};
use groupware::calendar::{
    hidden::{HiddenParticipantsMerge, InvalidParticipantPatch},
    identity::CalendarAddresses,
    participants::VisibleParticipants,
    rights::EventInstance,
};
use jmap_tools::{Key, Value};
use std::collections::VecDeque;
use types::{blob::BlobId, collection::Collection, id::Id};

pub(super) struct HiddenParticipants<'x> {
    full: JSCalendar<'x, Id, BlobId>,
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct OwnAdditions {
    pub base: bool,
    pub overrides: bool,
}

pub(super) struct MergedEvent<'x> {
    pub group: JSCalendar<'x, Id, BlobId>,
    pub additions: OwnAdditions,
    pub with_ignored_guests: Option<EventWithIgnoredGuests<'x>>,
}

impl<'x> HiddenParticipants<'x> {
    pub fn hide(group: &mut JSCalendar<'x, Id, BlobId>, identities: &CalendarAddresses) -> Self {
        let full = group.clone();
        for entry in group.entries_mut() {
            entry.retain_visible_participants(identities);
        }
        HiddenParticipants { full }
    }

    pub fn merge(
        mut self,
        before: &JSCalendar<'x, Id, BlobId>,
        after: JSCalendar<'x, Id, BlobId>,
        identities: &CalendarAddresses,
    ) -> Result<MergedEvent<'x>, InvalidParticipantPatch> {
        let mut additions = OwnAdditions::default();
        let mut ignored = Vec::new();
        let mut kept_entries = 0;
        let mut result = Ok(());
        let before_entries = before.entries();
        let mut after_entries = after
            .0
            .into_object()
            .and_then(|mut group| group.remove(&Key::Property(JSCalendarProperty::Entries)))
            .and_then(Value::into_array)
            .map(VecDeque::from)
            .unwrap_or_default();
        let has_removed_entries = after_entries.len() < before_entries.len();
        let mut before_entries = before_entries.iter();
        self.full.retain_entries(|full_entry| {
            let position = kept_entries;
            kept_entries += 1;
            let Some(before_entry) = before_entries.next() else {
                return true;
            };
            let Some(after_entry) = after_entries
                .iter()
                .position(|after_entry| before_entry.is_same_instance(after_entry))
                .and_then(|position| after_entries.remove(position))
            else {
                kept_entries -= usize::from(has_removed_entries);
                return !has_removed_entries;
            };
            match full_entry.merge_visible_changes(before_entry, after_entry, identities) {
                Ok(entry_additions) => {
                    additions.base |= entry_additions.base;
                    additions.overrides |= entry_additions.overrides;
                    if !entry_additions.ignored.is_empty() {
                        ignored.push((position, entry_additions.ignored));
                    }
                }
                Err(err) => result = Err(err),
            }
            true
        });
        result.map(|()| MergedEvent {
            with_ignored_guests: (!ignored.is_empty()).then(|| {
                let mut group = self.full.clone();
                for (position, guests) in ignored {
                    if let Some(entry) = group.entries_mut().get_mut(position) {
                        guests.insert_into(entry);
                    }
                }
                EventWithIgnoredGuests::new(group)
            }),
            group: self.full,
            additions,
        })
    }
}

pub(super) trait VisibleOverrides {
    fn into_visible_overrides(
        self,
        identities: &CalendarAddresses,
        account_id: u32,
        document_id: u32,
    ) -> EventValue<'static>;
}

impl VisibleOverrides for ICalendar {
    fn into_visible_overrides(
        self,
        identities: &CalendarAddresses,
        account_id: u32,
        document_id: u32,
    ) -> EventValue<'static> {
        self.into_jscalendar_with::<Id, BlobId, _>(
            ImportOptions::new()
                .include_ical_components(false)
                .return_first(true)
                .with_blob_id_generator(EmbeddedBlobIds::new(
                    account_id,
                    Collection::CalendarEvent,
                    document_id,
                )),
        )
        .ok()
        .and_then(|event| {
            let mut event = event.into_inner();
            event.retain_visible_participants(identities);
            event.into_object()
        })
        .and_then(|mut event| event.remove(&Key::Property(JSCalendarProperty::RecurrenceOverrides)))
        .unwrap_or(Value::Null)
    }
}
