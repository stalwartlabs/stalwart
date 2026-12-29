/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ArchivedCalendarEvent, CalendarEventContent, CalendarEventData, EVENT_PRIVATE, EVENT_SECRET,
    compare::{ComparedCalendar, ScopedCalendar},
};
use calcard::icalendar::{
    ArchivedICalendar, ArchivedICalendarClassification, ArchivedICalendarProperty,
    ArchivedICalendarValue, ICalendar, ICalendarClassification, ICalendarComponent,
    ICalendarComponentType, ICalendarEntry, ICalendarParameterName, ICalendarProperty,
    ICalendarValue,
};
use common::{GroupwareResourceRef, auth::AccessToken};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventPrivacy {
    #[default]
    Public,
    Private,
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyDenied {
    Forbidden,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventViewer {
    Owner,
    Sharee,
}

impl EventViewer {
    pub fn new(is_owner: bool) -> Self {
        if is_owner {
            EventViewer::Owner
        } else {
            EventViewer::Sharee
        }
    }

    pub fn of(access_token: &AccessToken, account_id: u32) -> Self {
        EventViewer::new(access_token.is_member(account_id))
    }

    pub fn is_owner(self) -> bool {
        self == EventViewer::Owner
    }
}

impl EventPrivacy {
    pub fn from_flags(flags: u16) -> Self {
        if flags & EVENT_SECRET != 0 {
            EventPrivacy::Secret
        } else if flags & EVENT_PRIVATE != 0 {
            EventPrivacy::Private
        } else {
            EventPrivacy::Public
        }
    }

    pub fn apply_to_flags(self, flags: u16) -> u16 {
        let flags = flags & !(EVENT_PRIVATE | EVENT_SECRET);
        match self {
            EventPrivacy::Public => flags,
            EventPrivacy::Private => flags | EVENT_PRIVATE,
            EventPrivacy::Secret => flags | EVENT_SECRET,
        }
    }

    pub fn from_value(value: &ICalendarValue) -> Self {
        match value {
            ICalendarValue::Classification(ICalendarClassification::Public) => EventPrivacy::Public,
            ICalendarValue::Classification(ICalendarClassification::Confidential) => {
                EventPrivacy::Secret
            }
            _ => EventPrivacy::Private,
        }
    }

    pub fn of_event(event: &ArchivedICalendar) -> Self {
        event
            .components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
            .flat_map(|component| component.entries.iter())
            .filter(|entry| matches!(entry.name, ArchivedICalendarProperty::Class))
            .filter_map(|entry| entry.values.first())
            .map(|value| match value {
                ArchivedICalendarValue::Classification(ArchivedICalendarClassification::Public) => {
                    EventPrivacy::Public
                }
                ArchivedICalendarValue::Classification(
                    ArchivedICalendarClassification::Confidential,
                ) => EventPrivacy::Secret,
                _ => EventPrivacy::Private,
            })
            .max()
            .unwrap_or_default()
    }

    pub fn is_public(self) -> bool {
        self == EventPrivacy::Public
    }

    pub fn check_access(self, viewer: EventViewer) -> Result<(), PrivacyDenied> {
        match self {
            _ if viewer.is_owner() => Ok(()),
            EventPrivacy::Public => Ok(()),
            EventPrivacy::Private => Err(PrivacyDenied::Forbidden),
            EventPrivacy::Secret => Err(PrivacyDenied::NotFound),
        }
    }

    pub fn may_be_set_by(self, viewer: EventViewer) -> bool {
        viewer.is_owner() || self.is_public()
    }

    fn classification(self) -> ICalendarClassification {
        match self {
            EventPrivacy::Public => ICalendarClassification::Public,
            EventPrivacy::Private => ICalendarClassification::Private,
            EventPrivacy::Secret => ICalendarClassification::Confidential,
        }
    }
}

pub trait CachedEventPrivacy {
    fn event_privacy(&self) -> Option<EventPrivacy>;
}

impl CachedEventPrivacy for GroupwareResourceRef<'_> {
    fn event_privacy(&self) -> Option<EventPrivacy> {
        self.event_flags().map(EventPrivacy::from_flags)
    }
}

impl ArchivedCalendarEvent {
    pub fn privacy(&self) -> EventPrivacy {
        EventPrivacy::from_flags(self.flags.to_native())
    }
}

impl CalendarEventContent {
    pub fn into_private_view(self) -> Self {
        CalendarEventContent {
            data: CalendarEventData {
                event: self.data.event.into_private_view(),
                alarms: Box::default(),
                ..self.data
            },
            preferences: vec![],
        }
    }
}

pub trait ICalendarPrivacy {
    fn privacy(&self) -> EventPrivacy;

    fn set_privacy(&mut self, privacy: EventPrivacy);

    fn into_private_view(self) -> ICalendar;
}

impl ICalendarPrivacy for ICalendar {
    fn privacy(&self) -> EventPrivacy {
        self.components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
            .flat_map(|component| component.entries.iter())
            .filter(|entry| entry.name == ICalendarProperty::Class)
            .filter_map(|entry| entry.values.first())
            .map(EventPrivacy::from_value)
            .max()
            .unwrap_or_default()
    }

    fn set_privacy(&mut self, privacy: EventPrivacy) {
        for component in self
            .components
            .iter_mut()
            .filter(|component| component.component_type.is_scheduling_object())
        {
            component
                .entries
                .retain(|entry| entry.name != ICalendarProperty::Class);
            if !privacy.is_public() {
                component.entries.push(ICalendarEntry {
                    name: ICalendarProperty::Class,
                    params: vec![],
                    values: [ICalendarValue::Classification(privacy.classification())].into(),
                });
            }
        }
    }

    fn into_private_view(self) -> ICalendar {
        let is_visible = self
            .components
            .iter()
            .map(|component| component.component_type.is_in_private_view())
            .collect::<Vec<_>>();
        let components = self
            .components
            .into_iter()
            .zip(&is_visible)
            .map(|(component, is_component_visible)| {
                if !is_component_visible {
                    return ICalendarComponent {
                        component_type: ICalendarComponentType::Other(Default::default()),
                        entries: vec![],
                        component_ids: vec![],
                    };
                }
                let entries = component
                    .entries
                    .into_iter()
                    .filter(|entry| component.component_type.shows_in_private_view(&entry.name))
                    .map(|mut entry| {
                        entry.params.retain(|param| {
                            matches!(
                                param.name,
                                ICalendarParameterName::Tzid
                                    | ICalendarParameterName::Value
                                    | ICalendarParameterName::Range
                            )
                        });
                        entry
                    })
                    .collect();
                let component_ids = component
                    .component_ids
                    .into_iter()
                    .filter(|id| is_visible.get(*id as usize).copied().unwrap_or_default())
                    .collect();
                ICalendarComponent {
                    component_type: component.component_type,
                    entries,
                    component_ids,
                }
            })
            .collect();

        let mut view = ICalendar { components };
        let redundant = ScopedCalendar::shared_data(&view).redundant_overrides();
        view.remove_overrides(&redundant);
        view
    }
}

pub trait OverrideRemoval {
    fn remove_overrides(&mut self, override_ids: &[u32]);
}

impl OverrideRemoval for ICalendar {
    fn remove_overrides(&mut self, override_ids: &[u32]) {
        if !override_ids.is_empty() {
            for component in &mut self.components {
                component
                    .component_ids
                    .retain(|id| !override_ids.contains(id));
            }
        }
    }
}

trait PrivateViewRules {
    fn is_in_private_view(&self) -> bool;

    fn shows_in_private_view(&self, property: &ICalendarProperty) -> bool;
}

impl PrivateViewRules for ICalendarComponentType {
    fn is_in_private_view(&self) -> bool {
        matches!(
            self,
            ICalendarComponentType::VCalendar
                | ICalendarComponentType::VEvent
                | ICalendarComponentType::VTodo
                | ICalendarComponentType::VTimezone
                | ICalendarComponentType::Standard
                | ICalendarComponentType::Daylight
        )
    }

    fn shows_in_private_view(&self, property: &ICalendarProperty) -> bool {
        match self {
            ICalendarComponentType::VCalendar => matches!(
                property,
                ICalendarProperty::Version
                    | ICalendarProperty::Prodid
                    | ICalendarProperty::Calscale
            ),
            ICalendarComponentType::VEvent | ICalendarComponentType::VTodo => matches!(
                property,
                ICalendarProperty::Uid
                    | ICalendarProperty::Dtstamp
                    | ICalendarProperty::Created
                    | ICalendarProperty::Sequence
                    | ICalendarProperty::Dtstart
                    | ICalendarProperty::Dtend
                    | ICalendarProperty::Duration
                    | ICalendarProperty::Due
                    | ICalendarProperty::EstimatedDuration
                    | ICalendarProperty::Transp
                    | ICalendarProperty::Class
                    | ICalendarProperty::RecurrenceId
                    | ICalendarProperty::Rrule
                    | ICalendarProperty::Rdate
                    | ICalendarProperty::Exdate
                    | ICalendarProperty::ShowWithoutTime
            ),
            _ => true,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/privacy/tests.rs"]
mod tests;
