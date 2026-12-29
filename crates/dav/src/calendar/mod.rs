/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod availability;
pub mod copy_move;
pub mod delete;
pub mod filter;
pub mod freebusy;
pub mod get;
pub mod mkcol;
pub mod proppatch;
pub mod query;
pub mod scheduling;
mod transfer;
pub mod update;
pub mod view;

use self::update::too_many_attendees;
use crate::{
    DavError, DavErrorCondition,
    common::{ContainerOperation, EventContent, MergedOverrides},
};
use calcard::icalendar::{ICalendar, ICalendarComponent, ICalendarComponentType};
use common::GroupwareResources;
use dav_proto::schema::{
    property::{CalDavProperty, CalendarData, DavProperty, WebDavProperty},
    response::CalCondition,
};
use groupware::calendar::{
    Alarm, CalendarEventData,
    alarm::ExpandAlarm,
    compare::RecurrenceComponents,
    event::writer::{EventWriteError, SchedulingPrecondition},
    privacy::{CachedEventPrivacy, EventPrivacy, EventViewer},
    user::UserDataError,
};
use hyper::StatusCode;

pub(crate) static CALENDAR_CONTAINER_PROPS: [DavProperty; 33] = [
    DavProperty::WebDav(WebDavProperty::CreationDate),
    DavProperty::WebDav(WebDavProperty::DisplayName),
    DavProperty::WebDav(WebDavProperty::GetETag),
    DavProperty::WebDav(WebDavProperty::GetLastModified),
    DavProperty::WebDav(WebDavProperty::ResourceType),
    DavProperty::WebDav(WebDavProperty::LockDiscovery),
    DavProperty::WebDav(WebDavProperty::SupportedLock),
    DavProperty::WebDav(WebDavProperty::CurrentUserPrincipal),
    DavProperty::WebDav(WebDavProperty::SyncToken),
    DavProperty::WebDav(WebDavProperty::Owner),
    DavProperty::WebDav(WebDavProperty::SupportedPrivilegeSet),
    DavProperty::WebDav(WebDavProperty::CurrentUserPrivilegeSet),
    DavProperty::WebDav(WebDavProperty::Acl),
    DavProperty::WebDav(WebDavProperty::AclRestrictions),
    DavProperty::WebDav(WebDavProperty::InheritedAclSet),
    DavProperty::WebDav(WebDavProperty::PrincipalCollectionSet),
    DavProperty::WebDav(WebDavProperty::SupportedReportSet),
    DavProperty::WebDav(WebDavProperty::QuotaAvailableBytes),
    DavProperty::WebDav(WebDavProperty::QuotaUsedBytes),
    DavProperty::CalDav(CalDavProperty::CalendarDescription),
    DavProperty::CalDav(CalDavProperty::SupportedCalendarData),
    DavProperty::CalDav(CalDavProperty::SupportedCollationSet),
    DavProperty::CalDav(CalDavProperty::SupportedCalendarComponentSet),
    DavProperty::CalDav(CalDavProperty::CalendarTimezone),
    DavProperty::CalDav(CalDavProperty::MaxResourceSize),
    DavProperty::CalDav(CalDavProperty::MinDateTime),
    DavProperty::CalDav(CalDavProperty::MaxDateTime),
    DavProperty::CalDav(CalDavProperty::MaxInstances),
    DavProperty::CalDav(CalDavProperty::MaxAttendeesPerInstance),
    DavProperty::CalDav(CalDavProperty::TimezoneServiceSet),
    DavProperty::CalDav(CalDavProperty::TimezoneId),
    DavProperty::CalDav(CalDavProperty::CalendarColor),
    DavProperty::CalDav(CalDavProperty::CalendarOrder),
];

pub(crate) static CALENDAR_ITEM_PROPS: [DavProperty; 20] = [
    DavProperty::WebDav(WebDavProperty::CreationDate),
    DavProperty::WebDav(WebDavProperty::DisplayName),
    DavProperty::WebDav(WebDavProperty::GetETag),
    DavProperty::WebDav(WebDavProperty::GetLastModified),
    DavProperty::WebDav(WebDavProperty::ResourceType),
    DavProperty::WebDav(WebDavProperty::LockDiscovery),
    DavProperty::WebDav(WebDavProperty::SupportedLock),
    DavProperty::WebDav(WebDavProperty::CurrentUserPrincipal),
    DavProperty::WebDav(WebDavProperty::SyncToken),
    DavProperty::WebDav(WebDavProperty::Owner),
    DavProperty::WebDav(WebDavProperty::SupportedPrivilegeSet),
    DavProperty::WebDav(WebDavProperty::CurrentUserPrivilegeSet),
    DavProperty::WebDav(WebDavProperty::Acl),
    DavProperty::WebDav(WebDavProperty::AclRestrictions),
    DavProperty::WebDav(WebDavProperty::InheritedAclSet),
    DavProperty::WebDav(WebDavProperty::PrincipalCollectionSet),
    DavProperty::WebDav(WebDavProperty::GetContentLanguage),
    DavProperty::WebDav(WebDavProperty::GetContentLength),
    DavProperty::WebDav(WebDavProperty::GetContentType),
    DavProperty::CalDav(CalDavProperty::CalendarData(CalendarData {
        properties: vec![],
        expand: None,
        limit_recurrence: None,
        limit_freebusy: None,
    })),
];

impl ContainerOperation {
    pub(crate) fn event_ids(
        self,
        resources: &GroupwareResources,
        path: &str,
        viewer: EventViewer,
    ) -> crate::Result<Vec<u32>> {
        let mut document_ids = Vec::new();
        for resource in resources.subtree(path).filter(|r| !r.is_container()) {
            match resource.resource.event_privacy() {
                _ if viewer.is_owner() => document_ids.push(resource.document_id()),
                Some(EventPrivacy::Public) => document_ids.push(resource.document_id()),
                Some(EventPrivacy::Secret) | None if self == ContainerOperation::Copy => {}
                _ => return Err(DavError::Code(StatusCode::FORBIDDEN)),
            }
        }
        Ok(document_ids)
    }
}

impl EventContent<'_> {
    pub(crate) fn attach_view(&mut self, mut view: CalendarEventData, needs_alarms: bool) {
        let merged_overrides = view.event.blank_unreachable_components();
        if needs_alarms {
            view.alarms = view.event.served_alarms();
        }
        *self = EventContent::View {
            stored: self.stored(),
            view,
            merged_overrides,
        };
    }
}

trait UnreachableComponents {
    fn blank_unreachable_components(&mut self) -> MergedOverrides;
}

impl UnreachableComponents for ICalendar {
    fn blank_unreachable_components(&mut self) -> MergedOverrides {
        let mut is_reachable = vec![false; self.components.len()];
        let mut pending = vec![0u32];
        while let Some(component_id) = pending.pop() {
            match is_reachable.get_mut(component_id as usize) {
                Some(is_reachable) if !*is_reachable => *is_reachable = true,
                _ => continue,
            }
            if let Some(component) = self.components.get(component_id as usize) {
                pending.extend_from_slice(&component.component_ids);
            }
        }

        let mut merged_overrides = MergedOverrides::default();
        for (component_id, (component, is_reachable)) in
            self.components.iter_mut().zip(&is_reachable).enumerate()
        {
            if *is_reachable {
                continue;
            }
            if component.component_type.is_event_or_todo() && component.is_recurrence_override() {
                merged_overrides.push(component_id as u32);
            }
            *component = ICalendarComponent {
                component_type: ICalendarComponentType::Other(Default::default()),
                entries: vec![],
                component_ids: vec![],
            };
        }
        merged_overrides.set_base(self.base_component_id());
        merged_overrides
    }
}

trait ServedAlarms {
    fn served_alarms(&self) -> Box<[Alarm]>;
}

impl ServedAlarms for ICalendar {
    fn served_alarms(&self) -> Box<[Alarm]> {
        self.components
            .iter()
            .enumerate()
            .filter(|(_, component)| component.component_type.is_event_or_todo())
            .flat_map(|(parent_id, component)| {
                component.component_ids.iter().filter_map(move |alarm_id| {
                    self.components
                        .get(*alarm_id as usize)
                        .filter(|alarm| alarm.component_type.is_alarm())
                        .and_then(|alarm| alarm.expand_alarm(*alarm_id as u16, parent_id as u16))
                })
            })
            .collect()
    }
}

impl From<UserDataError> for DavError {
    fn from(err: UserDataError) -> Self {
        DavError::Condition(
            DavErrorCondition::new(
                StatusCode::PRECONDITION_FAILED,
                CalCondition::ValidCalendarData,
            )
            .with_details(match err {
                UserDataError::TooManyKeywords => "Too many categories",
                UserDataError::KeywordTooLong => "Category too long",
                UserDataError::TooManyAlerts => "Too many alarms",
                UserDataError::TooManyInstances => {
                    "Too many recurrence instances with personal properties"
                }
                UserDataError::InvalidColor => "Invalid color",
            }),
        )
    }
}

impl From<EventWriteError> for DavError {
    fn from(err: EventWriteError) -> Self {
        match err {
            EventWriteError::NotFound => DavError::Code(StatusCode::NOT_FOUND),
            EventWriteError::Forbidden
            | EventWriteError::Refused(_)
            | EventWriteError::UidChanged(None)
            | EventWriteError::UidConflict { href: None, .. } => {
                DavError::Code(StatusCode::FORBIDDEN)
            }
            EventWriteError::InvalidObject => DavError::Condition(
                DavErrorCondition::new(
                    StatusCode::PRECONDITION_FAILED,
                    CalCondition::ValidCalendarObjectResource,
                )
                .with_details("iCalendar must contain exactly one UID and same component types"),
            ),
            EventWriteError::UidChanged(Some(path))
            | EventWriteError::UidConflict {
                href: Some(path), ..
            } => DavError::forbidden(CalCondition::NoUidConflict(path.into())),
            EventWriteError::UnsupportedComponent => {
                DavError::forbidden(CalCondition::SupportedCalendarComponent)
            }
            EventWriteError::ScheduleTagMismatch => DavError::Code(StatusCode::PRECONDITION_FAILED),
            EventWriteError::UserData(err) => err.into(),
            EventWriteError::TooManyAttendees(max_attendees) => too_many_attendees(max_attendees),
            EventWriteError::TooManyRecipients => {
                DavError::forbidden(CalCondition::MaxAttendeesPerInstance)
            }
            EventWriteError::Scheduling(precondition, err) => DavError::Condition(
                DavErrorCondition::new(
                    if precondition == SchedulingPrecondition::MaxAttendeesPerInstance {
                        StatusCode::FORBIDDEN
                    } else {
                        StatusCode::PRECONDITION_FAILED
                    },
                    match precondition {
                        SchedulingPrecondition::SameOrganizerInAllComponents => {
                            CalCondition::SameOrganizerInAllComponents
                        }
                        SchedulingPrecondition::ValidOrganizer => CalCondition::ValidOrganizer,
                        SchedulingPrecondition::AllowedAttendeeObjectChange => {
                            CalCondition::AllowedAttendeeObjectChange
                        }
                        SchedulingPrecondition::ValidSchedulingMessage => {
                            CalCondition::ValidSchedulingMessage
                        }
                        SchedulingPrecondition::MaxAttendeesPerInstance => {
                            CalCondition::MaxAttendeesPerInstance
                        }
                    },
                )
                .with_details(err.to_string()),
            ),
            EventWriteError::Store(err) => DavError::Internal(err),
        }
    }
}
