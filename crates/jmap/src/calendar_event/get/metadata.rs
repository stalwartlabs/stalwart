/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::project::PrivateViewProperty;
use crate::calendar_event::CalendarSyntheticId;
use calcard::jscalendar::{JSCalendarDateTime, JSCalendarProperty, JSCalendarValue};
use common::CachedName;
use groupware::calendar::{
    EVENT_DRAFT, EVENT_HIDE_ATTENDEES, EVENT_INVITE_OTHERS, EVENT_INVITE_SELF,
};
use jmap_tools::{Key, Map, Value};
use types::{blob::BlobId, id::Id};

pub(super) struct EventMetadata<'x> {
    pub(super) flags: u16,
    pub(super) calendar_ids: &'x [CachedName],
    pub(super) is_private_view: bool,
    pub(super) use_default_alerts: bool,
    pub(super) is_origin: bool,
    pub(super) utc_range: Option<(i64, i64)>,
}

impl EventMetadata<'_> {
    pub(super) fn to_object(
        &self,
        id: Id,
        properties: &[JSCalendarProperty<Id>],
    ) -> Map<'static, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>> {
        let mut result = Map::with_capacity(properties.len());
        self.insert_properties(&mut result, id, properties);
        result
    }

    pub(super) fn insert_properties(
        &self,
        result: &mut Map<'_, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>,
        id: Id,
        properties: &[JSCalendarProperty<Id>],
    ) {
        for property in properties
            .iter()
            .filter(|property| !self.is_private_view || property.is_private_view_property())
        {
            let value = match property {
                JSCalendarProperty::Id => Value::Element(JSCalendarValue::Id(id)),
                JSCalendarProperty::BaseEventId if id.is_synthetic() => {
                    Value::Element(JSCalendarValue::Id(id.document_id().into()))
                }
                JSCalendarProperty::BaseEventId => Value::Null,
                JSCalendarProperty::CalendarIds => {
                    Value::Object(Map::from_iter(self.calendar_ids.iter().map(|name| {
                        (
                            Key::Property(JSCalendarProperty::IdValue(Id::from(name.parent_id))),
                            Value::Bool(true),
                        )
                    })))
                }
                JSCalendarProperty::IsDraft => Value::Bool(self.flags & EVENT_DRAFT != 0),
                JSCalendarProperty::IsOrigin => Value::Bool(self.is_origin),
                JSCalendarProperty::MayInviteSelf => {
                    Value::Bool(self.flags & EVENT_INVITE_SELF != 0)
                }
                JSCalendarProperty::MayInviteOthers => {
                    Value::Bool(self.flags & EVENT_INVITE_OTHERS != 0)
                }
                JSCalendarProperty::HideAttendees => {
                    Value::Bool(self.flags & EVENT_HIDE_ATTENDEES != 0)
                }
                JSCalendarProperty::UseDefaultAlerts => Value::Bool(self.use_default_alerts),
                JSCalendarProperty::UtcStart => match self.utc_range {
                    Some((start, _)) => Value::Element(JSCalendarValue::DateTime(
                        JSCalendarDateTime::new(start, false),
                    )),
                    None => continue,
                },
                JSCalendarProperty::UtcEnd => match self.utc_range {
                    Some((_, end)) => Value::Element(JSCalendarValue::DateTime(
                        JSCalendarDateTime::new(end, false),
                    )),
                    None => continue,
                },
                _ => continue,
            };
            result.insert_unchecked(property.clone(), value);
        }
    }
}
