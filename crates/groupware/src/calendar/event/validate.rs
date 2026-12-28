/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::calendar::{
    SupportedComponent,
    compare::ComparisonScope,
    event::writer::{EventWriteError, EventWriteResult},
    privacy::{CachedEventPrivacy, EventPrivacy, EventViewer},
};
use calcard::icalendar::ICalendar;
use common::GroupwareResources;

pub trait EventUids {
    fn assert_unique_event_uid(
        &self,
        calendar_id: u32,
        uid: &str,
        viewer: EventViewer,
        replaced: Option<u32>,
    ) -> EventWriteResult<()>;
}

pub(super) trait SubmittedCalendar {
    fn validate_object(&self) -> EventWriteResult<(&str, SupportedComponent)>;

    fn serves(&self, submitted: &Self) -> bool;
}

impl EventUids for GroupwareResources {
    fn assert_unique_event_uid(
        &self,
        calendar_id: u32,
        uid: &str,
        viewer: EventViewer,
        replaced: Option<u32>,
    ) -> EventWriteResult<()> {
        let mut hidden_conflict = None;
        for path in self
            .children_with_uid(calendar_id, uid)
            .filter(|path| Some(path.document_id()) != replaced)
        {
            if viewer.is_owner()
                || path
                    .resource
                    .event_privacy()
                    .is_some_and(|privacy| privacy != EventPrivacy::Secret)
            {
                return Err(EventWriteError::UidConflict {
                    document_id: path.document_id(),
                    href: Some(self.format_resource(path)),
                });
            }
            hidden_conflict.get_or_insert(path.document_id());
        }

        match hidden_conflict {
            Some(document_id) => Err(EventWriteError::UidConflict {
                document_id,
                href: None,
            }),
            None => Ok(()),
        }
    }
}

impl EventViewer {
    pub fn assert_access(self, privacy: Option<EventPrivacy>) -> EventWriteResult<()> {
        match privacy {
            Some(privacy) => privacy.check_access(self).map_err(EventWriteError::from),
            None if self.is_owner() => Ok(()),
            None => Err(EventWriteError::NotFound),
        }
    }
}

impl SubmittedCalendar for ICalendar {
    fn validate_object(&self) -> EventWriteResult<(&str, SupportedComponent)> {
        self.single_object()
            .map(|(uid, object_type)| (uid, SupportedComponent::from(object_type)))
            .ok_or(EventWriteError::InvalidObject)
    }

    fn serves(&self, submitted: &ICalendar) -> bool {
        self == submitted || ComparisonScope::SharedData.component_eq(self, 0, submitted, 0)
    }
}
