/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ArchivedCalendarEventContent, ArchivedCalendarEventData, CalendarEventContent,
    CalendarEventData, EventPreferences,
};

impl CalendarEventContent {
    pub fn unfiltered(&self) -> &CalendarEventData {
        &self.data
    }

    pub fn unfiltered_mut(&mut self) -> &mut CalendarEventData {
        &mut self.data
    }

    pub fn unfiltered_with_preferences(
        &mut self,
        account_id: u32,
    ) -> (&mut CalendarEventData, Option<&EventPreferences>) {
        let preferences = self
            .preferences
            .iter()
            .find(|preferences| preferences.account_id == account_id);
        (&mut self.data, preferences)
    }

    pub fn into_unfiltered(self) -> CalendarEventData {
        self.data
    }
}

impl ArchivedCalendarEventContent {
    pub fn unfiltered(&self) -> &ArchivedCalendarEventData {
        &self.data
    }
}
