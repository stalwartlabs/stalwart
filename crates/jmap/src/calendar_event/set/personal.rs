/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{EventSet, update::EventEdit};
use crate::calendar_event::error::EventRejection;
use calcard::icalendar::ICalendar;
use groupware::calendar::user::{
    ICalendarUserData, UpdatedPolicy, UserDataSplit, UserDataUpdate, UserDataView,
};
use store::write::now;

pub(super) struct EventSplit {
    pub(super) previous: Option<ICalendar>,
    pub(super) is_stored_event: bool,
    pub(super) updated: Option<i64>,
    pub(super) dropped_overrides: Vec<i64>,
}

impl EventSet<'_> {
    pub(super) fn split_personal(
        &self,
        edit: &mut EventEdit<'_>,
        previous: ICalendar,
        is_personal: bool,
        adds_hidden_guest: bool,
    ) -> Result<EventSplit, EventRejection> {
        let changes_metadata = edit.changes_metadata();
        if !self.ctx.is_owner() {
            self.split_sharee(
                edit,
                previous,
                is_personal,
                changes_metadata,
                adds_hidden_guest,
            )
        } else if is_personal {
            let (mut event, previous) = if changes_metadata {
                (previous.clone(), Some(previous))
            } else {
                (previous, None)
            };
            let dropped_overrides = event.copy_user_data(&edit.content.unfiltered().event);
            edit.content.unfiltered_mut().event = event;
            Ok(EventSplit {
                previous,
                is_stored_event: false,
                updated: None,
                dropped_overrides,
            })
        } else {
            Ok(EventSplit {
                previous: Some(previous),
                is_stored_event: false,
                updated: None,
                dropped_overrides: Vec::new(),
            })
        }
    }

    fn split_sharee(
        &self,
        edit: &mut EventEdit<'_>,
        previous: ICalendar,
        is_personal: bool,
        changes_metadata: bool,
        adds_hidden_guest: bool,
    ) -> Result<EventSplit, EventRejection> {
        let previous_preferences = edit.previous_preferences.as_ref();
        let (data, current) = edit.content.unfiltered_with_preferences(self.personal_id);
        let user_data = UserDataUpdate {
            account_id: self.personal_id,
            view: UserDataView::Full,
            previous: previous_preferences,
            current,
            updated: if edit.was_origin {
                UpdatedPolicy::Server(now() as i64)
            } else {
                UpdatedPolicy::Client
            },
        };
        let event = &mut data.event;
        let (preferences, split) = if is_personal {
            (
                event.extract_user_preferences(&previous, user_data)?,
                UserDataSplit::UserDataOnly,
            )
        } else {
            event.split_user_data(&previous, user_data)?
        };
        let is_stored_event = split == UserDataSplit::UserDataOnly && !adds_hidden_guest;
        let updated = (is_stored_event
            && edit.was_origin
            && previous_preferences.map_or(0, |previous| previous.updated) != preferences.updated)
            .then_some(preferences.updated);
        let previous = if is_stored_event && !changes_metadata {
            *event = previous;
            None
        } else {
            if is_stored_event {
                *event = previous.clone();
            }
            Some(previous)
        };
        edit.content.set_preferences(preferences);
        Ok(EventSplit {
            previous,
            is_stored_event,
            updated,
            dropped_overrides: Vec::new(),
        })
    }
}
