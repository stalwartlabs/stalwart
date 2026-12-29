/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::calendar::{
    ArchivedCalendarEventContent, ArchivedEventPreferences, CalendarEventContent, EVENT_DRAFT,
    EventPreferences, PREF_HAS_ALERTS,
    alarm::{
        AlarmSource, AlarmTarget, CalendarAlarm, PersonalAlarms,
        alerts::{DefaultAlerts, ICalendarShowWithoutTime},
    },
};
use store::write::serialize::rkyv_deserialize;
use trc::AddContext;

#[derive(Debug, Default)]
pub struct EventAlarmUsers {
    pub(super) with_time: bool,
    pub(super) is_draft: bool,
    owner: Option<EventAlarmUser>,
    sharees: Vec<EventAlarmUser>,
}

#[derive(Debug)]
pub(super) struct EventAlarmUser {
    pub(super) target: AlarmTarget,
    pub(super) uses_defaults: bool,
    alarms: PersonalAlarms,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EventAlarms(pub(super) Vec<CalendarAlarm>);

pub trait EventAlarmPreferences {
    fn account_id(&self) -> u32;

    fn uses_default_alerts(&self) -> bool;

    fn has_stored_alerts(&self) -> bool;

    fn personal_alarms(&self) -> trc::Result<PersonalAlarms>;

    fn is_alerted_sharee(&self, owner_id: u32) -> bool {
        self.account_id() != owner_id && (self.uses_default_alerts() || self.has_stored_alerts())
    }
}

pub trait EventAlarmContent {
    type Preferences: EventAlarmPreferences;

    fn shows_without_time(&self) -> bool;

    fn user_preferences(&self, account_id: u32) -> Option<&Self::Preferences>;

    fn all_preferences(&self) -> impl Iterator<Item = &Self::Preferences>;

    fn uses_default_alerts(&self, account_id: u32) -> bool {
        self.user_preferences(account_id)
            .is_some_and(EventAlarmPreferences::uses_default_alerts)
    }
}

impl EventAlarmPreferences for EventPreferences {
    fn account_id(&self) -> u32 {
        self.account_id
    }

    fn uses_default_alerts(&self) -> bool {
        EventPreferences::use_default_alerts(self)
    }

    fn has_stored_alerts(&self) -> bool {
        self.instances
            .iter()
            .any(|instance| instance.flags & PREF_HAS_ALERTS != 0)
    }

    fn personal_alarms(&self) -> trc::Result<PersonalAlarms> {
        Ok(PersonalAlarms::new(self))
    }
}

impl EventAlarmPreferences for ArchivedEventPreferences {
    fn account_id(&self) -> u32 {
        self.account_id.to_native()
    }

    fn uses_default_alerts(&self) -> bool {
        ArchivedEventPreferences::use_default_alerts(self)
    }

    fn has_stored_alerts(&self) -> bool {
        self.instances
            .iter()
            .any(|instance| instance.flags & PREF_HAS_ALERTS != 0)
    }

    fn personal_alarms(&self) -> trc::Result<PersonalAlarms> {
        rkyv_deserialize::<_, EventPreferences>(self)
            .caused_by(trc::location!())
            .map(|preferences| PersonalAlarms::new(&preferences))
    }
}

impl EventAlarmContent for CalendarEventContent {
    type Preferences = EventPreferences;

    fn shows_without_time(&self) -> bool {
        self.data.event.shows_without_time()
    }

    fn user_preferences(&self, account_id: u32) -> Option<&Self::Preferences> {
        self.preferences(account_id)
    }

    fn all_preferences(&self) -> impl Iterator<Item = &Self::Preferences> {
        self.preferences.iter()
    }
}

impl EventAlarmContent for ArchivedCalendarEventContent {
    type Preferences = ArchivedEventPreferences;

    fn shows_without_time(&self) -> bool {
        self.data.event.shows_without_time()
    }

    fn user_preferences(&self, account_id: u32) -> Option<&Self::Preferences> {
        self.preferences(account_id)
    }

    fn all_preferences(&self) -> impl Iterator<Item = &Self::Preferences> {
        self.preferences.iter()
    }
}

impl EventAlarmUser {
    fn owner<C: EventAlarmContent>(account_id: u32, content: &C) -> Self {
        EventAlarmUser {
            target: AlarmTarget::Owner,
            uses_defaults: content.uses_default_alerts(account_id),
            alarms: PersonalAlarms::default(),
        }
    }

    fn has_alarms(&self) -> bool {
        match self.target {
            AlarmTarget::Owner => true,
            AlarmTarget::Sharee(_) => self.uses_defaults || !self.alarms.is_empty(),
        }
    }

    pub(super) fn source<'x>(&'x self, defaults: &'x DefaultAlerts) -> AlarmSource<'x> {
        match self.target {
            AlarmTarget::Owner => AlarmSource::Stored(defaults),
            AlarmTarget::Sharee(_) => AlarmSource::Personal(&self.alarms, defaults),
        }
    }
}

impl EventAlarmUsers {
    pub fn new<C: EventAlarmContent>(account_id: u32, content: &C) -> trc::Result<Self> {
        let mut sharees = Vec::new();
        for preferences in content
            .all_preferences()
            .filter(|preferences| preferences.is_alerted_sharee(account_id))
        {
            let sharee = EventAlarmUser {
                target: AlarmTarget::Sharee(preferences.account_id()),
                uses_defaults: preferences.uses_default_alerts(),
                alarms: preferences.personal_alarms()?,
            };
            if sharee.has_alarms() {
                sharees.push(sharee);
            }
        }
        sharees.sort_unstable_by_key(|sharee| sharee.target);

        Ok(EventAlarmUsers {
            with_time: !content.shows_without_time(),
            is_draft: false,
            owner: Some(EventAlarmUser::owner(account_id, content)),
            sharees,
        })
    }

    pub fn for_target<C: EventAlarmContent>(
        account_id: u32,
        content: &C,
        target: AlarmTarget,
    ) -> trc::Result<Self> {
        let mut users = EventAlarmUsers {
            with_time: !content.shows_without_time(),
            is_draft: false,
            owner: None,
            sharees: Vec::new(),
        };
        match target {
            AlarmTarget::Owner => {
                users.owner = Some(EventAlarmUser::owner(account_id, content));
            }
            AlarmTarget::Sharee(sharee_id) => {
                if let Some(preferences) = content
                    .user_preferences(sharee_id)
                    .filter(|preferences| preferences.is_alerted_sharee(account_id))
                {
                    let sharee = EventAlarmUser {
                        target,
                        uses_defaults: preferences.uses_default_alerts(),
                        alarms: preferences.personal_alarms()?,
                    };
                    if sharee.has_alarms() {
                        users.sharees.push(sharee);
                    }
                }
            }
        }

        Ok(users)
    }

    pub(super) fn users(&self) -> impl Iterator<Item = &EventAlarmUser> {
        self.owner.iter().chain(self.sharees.iter())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.owner.is_none() && self.sharees.is_empty()
    }

    pub fn targets<C: EventAlarmContent>(
        account_id: u32,
        content: &C,
    ) -> impl Iterator<Item = AlarmTarget> {
        std::iter::once(AlarmTarget::Owner).chain(
            content
                .all_preferences()
                .filter(move |preferences| preferences.is_alerted_sharee(account_id))
                .map(|preferences| AlarmTarget::Sharee(preferences.account_id())),
        )
    }

    pub fn task_ids<C: EventAlarmContent>(
        account_id: u32,
        document_id: u32,
        content: &C,
    ) -> impl Iterator<Item = u64> {
        Self::targets(account_id, content)
            .map(move |target| target.task_id().resolve(account_id, document_id))
    }

    pub fn with_event_flags(mut self, flags: u16) -> Self {
        self.is_draft = flags & EVENT_DRAFT != 0;
        self
    }
}

impl EventAlarms {
    pub fn into_alarm(mut self) -> Option<CalendarAlarm> {
        self.0.pop()
    }
}

impl IntoIterator for EventAlarms {
    type Item = CalendarAlarm;
    type IntoIter = std::vec::IntoIter<CalendarAlarm>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/groupware/src/calendar/alarm/schedule/tests.rs"]
mod tests;
