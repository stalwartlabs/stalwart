/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::parent_ids::ParentIds,
    calendar_event::{
        EventMap, EventValue, JSCalendarEntries,
        error::EventRejection,
        lossless::{LosslessChanges, LosslessPointer, MissingProperties, RequiredProperties},
        occurrence::UniqueOccurrences,
        validate::{
            BooleanValue, CalendarIdSet, EventEmailAddresses, EventTimeZones, OverridePatch,
            OverridePointer, PropertyName,
        },
    },
};
use calcard::{
    common::timezone::Tz,
    icalendar::ICalendarDuration,
    jscalendar::{
        JSCALENDAR_VERSION, JSCalendar, JSCalendarDateTime, JSCalendarProperty, JSCalendarValue,
    },
};
use common::{DavName, GroupwareResources};
use groupware::calendar::{
    CalendarEvent, CalendarEventContent, EVENT_DRAFT, EVENT_HIDE_ATTENDEES, EVENT_INVITE_OTHERS,
    EVENT_INVITE_SELF, expand::LocalTimeResolver,
};
use jiff::Timestamp;
use jmap_proto::{error::set::SetError, object::IdValue};
use jmap_tools::{Element, JsonPointer, JsonPointerHandler, JsonPointerItem, Key, Value};
use std::{borrow::Cow, str::FromStr};
use types::{blob::BlobId, id::Id};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EventWrite {
    Create,
    Copy,
    Update,
}

pub(super) struct EventPatch<'x> {
    pub(super) cache: &'x GroupwareResources,
    pub(super) personal_id: u32,
    pub(super) write: EventWrite,
    pub(super) id: Option<Id>,
    pub(super) is_origin: Option<bool>,
}

type PatchError = SetError<JSCalendarProperty<Id>>;

struct PatchedEvent<'a, 'x> {
    patch: &'a EventPatch<'a>,
    event: &'a mut CalendarEvent,
    content: &'a mut CalendarEventContent,
    entry: &'a mut EventValue<'x>,
    utc_start: Option<i64>,
    utc_end: Option<i64>,
    has_start: bool,
    has_duration: bool,
    has_main_location: bool,
    has_dependent_property: bool,
    has_recurrence_changes: bool,
    missing_properties: MissingProperties,
    lossless_pointers: Vec<JsonPointer<JSCalendarProperty<Id>>>,
}

impl EventPatch<'_> {
    pub(super) fn apply<'x>(
        &self,
        updates: EventValue<'x>,
        event: &mut CalendarEvent,
        content: &mut CalendarEventContent,
        js_calendar_group: &mut JSCalendar<'x, Id, BlobId>,
    ) -> Result<bool, PatchError> {
        let used_default_alerts = self.uses_default_alerts(content);
        let entry = js_calendar_group
            .first_entry_mut()
            .ok_or(EventRejection::MissingEntry)?;
        let missing_properties = match entry.as_object() {
            Some(entries) if self.write != EventWrite::Create => entries.missing_properties(),
            _ => MissingProperties::default(),
        };
        let mut patched = PatchedEvent {
            patch: self,
            event,
            content,
            entry,
            utc_start: None,
            utc_end: None,
            has_start: false,
            has_duration: false,
            has_main_location: false,
            has_dependent_property: false,
            has_recurrence_changes: false,
            missing_properties,
            lossless_pointers: Vec::new(),
        };
        for (key, value) in updates.into_expanded_object() {
            if self.write == EventWrite::Create && value.is_null() {
                continue;
            }
            match key {
                Key::Property(property) => patched.apply_property(property, value)?,
                key => patched.apply_unknown(key, value)?,
            }
        }
        let has_recurrence_changes = patched.has_recurrence_changes;
        patched.finish()?;
        if has_recurrence_changes {
            js_calendar_group.assert_unique_occurrences()?;
        }
        Ok(self.uses_default_alerts(content) != used_default_alerts)
    }

    fn uses_default_alerts(&self, content: &CalendarEventContent) -> bool {
        content
            .preferences(self.personal_id)
            .is_some_and(|preferences| preferences.use_default_alerts())
    }

    fn calendars_time_zone(&self, names: &[DavName]) -> Tz {
        let mut time_zones = names.iter().map(|name| {
            self.cache
                .container_resource_by_id(name.parent_id)
                .and_then(|resource| {
                    resource
                        .calendar_preferences(self.personal_id)
                        .map(|preferences| preferences.tz)
                })
        });
        let first = time_zones.next().flatten();
        first
            .filter(|tz| time_zones.all(|other| other == Some(*tz)))
            .unwrap_or(Tz::UTC)
    }
}

impl<'x> PatchedEvent<'_, 'x> {
    fn apply_unknown(
        &mut self,
        key: Key<'x, JSCalendarProperty<Id>>,
        value: EventValue<'x>,
    ) -> Result<(), PatchError> {
        if !key.to_string().is_valid_property_name() {
            return Err(SetError::invalid_properties()
                .with_property(key.to_owned())
                .with_description("Invalid property."));
        }
        if let Value::Object(entries) = &mut *self.entry {
            if value.is_null() {
                entries.remove(&key);
            } else {
                entries.insert(key, value);
            }
        }
        Ok(())
    }

    fn apply_property(
        &mut self,
        property: JSCalendarProperty<Id>,
        value: EventValue<'x>,
    ) -> Result<(), PatchError> {
        match (property, value) {
            (JSCalendarProperty::IsDraft, value @ (Value::Bool(_) | Value::Null)) => {
                if !value.is_same_boolean(true) {
                    self.event.flags &= !EVENT_DRAFT;
                } else if self.patch.write == EventWrite::Update
                    && self.event.flags & EVENT_DRAFT == 0
                {
                    return Err(SetError::invalid_properties()
                        .with_property(JSCalendarProperty::IsDraft)
                        .with_description(
                            "isDraft cannot be set to true on an event that is not a draft.",
                        ));
                } else {
                    self.event.flags |= EVENT_DRAFT;
                }
            }
            (
                property @ (JSCalendarProperty::MayInviteSelf
                | JSCalendarProperty::MayInviteOthers
                | JSCalendarProperty::HideAttendees),
                value @ (Value::Bool(_) | Value::Null),
            ) => {
                let flag = match property {
                    JSCalendarProperty::MayInviteSelf => EVENT_INVITE_SELF,
                    JSCalendarProperty::MayInviteOthers => EVENT_INVITE_OTHERS,
                    _ => EVENT_HIDE_ATTENDEES,
                };
                if value.is_same_boolean(true) {
                    self.event.flags |= flag;
                } else {
                    self.event.flags &= !flag;
                }
            }
            (JSCalendarProperty::UseDefaultAlerts, value @ (Value::Bool(_) | Value::Null)) => {
                self.content
                    .preferences_mut(self.patch.personal_id)
                    .set_use_default_alerts(value.is_same_boolean(true))
                    .map_err(EventRejection::from)?;
            }
            (JSCalendarProperty::UtcStart, Value::Element(JSCalendarValue::DateTime(start))) => {
                self.utc_start = Some(start.timestamp);
            }
            (JSCalendarProperty::UtcEnd, Value::Element(JSCalendarValue::DateTime(end))) => {
                self.utc_end = Some(end.timestamp);
            }
            (JSCalendarProperty::CalendarIds, value) => {
                if !value.is_calendar_id_set() {
                    return Err(EventRejection::InvalidCalendarIds.into());
                }
                self.event
                    .names
                    .patch_parent_ids(None, value)
                    .map_err(EventRejection::from)?;
            }
            (JSCalendarProperty::Version, value) => {
                if !matches!(&value, Value::Str(version) if version == JSCALENDAR_VERSION) {
                    return Err(SetError::invalid_properties()
                        .with_property(JSCalendarProperty::Version)
                        .with_description(concat!(
                            "Unsupported JSCalendar version, only version ",
                            "2.0 is supported."
                        )));
                }
            }
            (JSCalendarProperty::Excluded, _) => {
                return Err(EventRejection::MisplacedExcluded.into());
            }
            (JSCalendarProperty::Pointer(pointer), value) => self.apply_pointer(pointer, value)?,
            (JSCalendarProperty::Id, value) => {
                if !self.patch.id.is_some_and(|expected| value.is_id(expected)) {
                    return Err(EventRejection::Immutable(JSCalendarProperty::Id).into());
                }
            }
            (JSCalendarProperty::IsOrigin, value) => {
                if !value.is_null()
                    && (value.as_bool().is_none() || value.as_bool() != self.patch.is_origin)
                {
                    return Err(EventRejection::Immutable(JSCalendarProperty::IsOrigin).into());
                }
            }
            (property @ (JSCalendarProperty::BaseEventId | JSCalendarProperty::Method), value) => {
                if !value.is_null() {
                    return Err(EventRejection::Immutable(property).into());
                }
            }
            (
                property @ (JSCalendarProperty::IsDraft
                | JSCalendarProperty::MayInviteSelf
                | JSCalendarProperty::MayInviteOthers
                | JSCalendarProperty::HideAttendees
                | JSCalendarProperty::UseDefaultAlerts
                | JSCalendarProperty::UtcStart
                | JSCalendarProperty::UtcEnd),
                _,
            ) => return Err(EventRejection::InvalidValue(property).into()),
            (property, value) => self.replace(property, value)?,
        }
        Ok(())
    }

    fn replace(
        &mut self,
        property: JSCalendarProperty<Id>,
        value: EventValue<'x>,
    ) -> Result<(), PatchError> {
        match &property {
            JSCalendarProperty::Start => self.has_start = true,
            JSCalendarProperty::Duration => self.has_duration = true,
            JSCalendarProperty::RecurrenceOverrides => {
                self.has_recurrence_changes = true;
                match &value {
                    Value::Object(overrides) => overrides
                        .values()
                        .try_for_each(OverridePatch::validate_override_patch)?,
                    Value::Null => {}
                    _ => return Err(EventRejection::InvalidValue(property).into()),
                }
            }
            JSCalendarProperty::RecurrenceId | JSCalendarProperty::RecurrenceRule => {
                self.has_recurrence_changes = true;
            }
            JSCalendarProperty::MainLocationId => self.has_main_location = true,
            JSCalendarProperty::SentBy | JSCalendarProperty::RecurrenceIdTimeZone => {
                self.has_dependent_property = true;
            }
            _ => {}
        }
        if let Value::Object(entries) = &mut *self.entry {
            entries.assert_lossless(&property, &value)?;
            entries.insert(property, value);
        }
        Ok(())
    }

    fn apply_pointer(
        &mut self,
        pointer: JsonPointer<JSCalendarProperty<Id>>,
        value: EventValue<'x>,
    ) -> Result<(), PatchError> {
        let root = match pointer.first() {
            Some(JsonPointerItem::Key(Key::Property(property))) => Some(property),
            _ => None,
        };
        let (pointer, value) = match root {
            Some(JSCalendarProperty::Excluded) => {
                return Err(EventRejection::MisplacedExcluded.into());
            }
            Some(JSCalendarProperty::Version) => {
                return Err(SetError::invalid_patch()
                    .with_property(JSCalendarProperty::Pointer(pointer))
                    .with_description("The version property cannot be patched."));
            }
            Some(JSCalendarProperty::CalendarIds) => {
                self.event
                    .names
                    .patch_parent_ids(pointer.as_slice().get(1), value)
                    .map_err(EventRejection::from)?;
                return Ok(());
            }
            Some(JSCalendarProperty::RecurrenceOverrides) => {
                self.has_recurrence_changes = true;
                pointer.validate_override_pointer(&value)?;
                match self.entry.acknowledged_alert_pointer(&pointer) {
                    Some(alert_pointer) => (alert_pointer, value.into_acknowledged()),
                    None => (pointer, value),
                }
            }
            Some(JSCalendarProperty::RecurrenceRule) => {
                self.has_recurrence_changes = true;
                (pointer, value)
            }
            _ => (pointer, value),
        };
        let is_lossless = pointer.is_lossless_in(self.entry);
        if self.entry.patch_jptr(pointer.iter(), value) {
            if is_lossless {
                self.lossless_pointers.push(pointer);
            }
            Ok(())
        } else {
            Err(if self.patch.write == EventWrite::Update {
                SetError::invalid_patch()
            } else {
                SetError::invalid_properties()
            }
            .with_property(JSCalendarProperty::Pointer(pointer))
            .with_description("Patch operation failed."))
        }
    }

    fn finish(self) -> Result<(), PatchError> {
        for pointer in &self.lossless_pointers {
            pointer.assert_lossless_in(self.entry)?;
        }
        let entries = self
            .entry
            .as_object_mut()
            .ok_or(EventRejection::MissingEntry)?;
        entries.validate_time_zones()?;
        entries.validate_email_addresses()?;
        if self.has_recurrence_changes {
            entries.assert_no_recurring_instance()?;
        }
        if self.utc_start.is_some() && self.has_start {
            return Err(SetError::invalid_properties()
                .with_properties([JSCalendarProperty::UtcStart, JSCalendarProperty::Start])
                .with_description("utcStart cannot be set together with start."));
        }
        if self.utc_end.is_some() && self.has_duration {
            return Err(SetError::invalid_properties()
                .with_properties([JSCalendarProperty::UtcEnd, JSCalendarProperty::Duration])
                .with_description("utcEnd cannot be set together with duration."));
        }
        if self.utc_start.is_some() || self.utc_end.is_some() {
            let tz = match entries.time_zone() {
                Some(tz) => tz,
                None => {
                    let tz = self.patch.calendars_time_zone(&self.event.names);
                    entries.insert(
                        Key::Property(JSCalendarProperty::TimeZone),
                        Value::Str(tz.name().unwrap_or(Cow::Borrowed("Etc/UTC"))),
                    );
                    tz
                }
            };
            if let Some(start) = self.utc_start {
                entries.set_utc_start(start, tz)?;
            }
            if let Some(end) = self.utc_end {
                entries.set_utc_end(end, self.utc_start, tz)?;
            }
        }
        entries.assert_required_properties(self.missing_properties)?;
        if self.has_main_location {
            entries.assert_main_location()?;
        }
        if self.has_dependent_property {
            entries.assert_dependent_properties()?;
        }
        if self.event.names.is_empty() {
            return Err(SetError::invalid_properties()
                .with_property(JSCalendarProperty::CalendarIds)
                .with_description("Event has to belong to at least one calendar."));
        }
        Ok(())
    }
}

trait PatchedDates {
    fn assert_no_recurring_instance(&self) -> Result<(), PatchError>;

    fn time_zone(&self) -> Option<Tz>;

    fn set_utc_start(&mut self, start: i64, tz: Tz) -> Result<(), PatchError>;

    fn set_utc_end(&mut self, end: i64, utc_start: Option<i64>, tz: Tz) -> Result<(), PatchError>;
}

impl PatchedDates for EventMap<'_> {
    fn assert_no_recurring_instance(&self) -> Result<(), PatchError> {
        let has_value = |property| {
            self.get(&Key::Property(property))
                .is_some_and(|value| !value.is_null())
        };
        if !has_value(JSCalendarProperty::RecurrenceId) {
            return Ok(());
        }
        let conflict = if has_value(JSCalendarProperty::RecurrenceRule) {
            JSCalendarProperty::RecurrenceRule
        } else if self
            .get(&Key::Property(JSCalendarProperty::RecurrenceOverrides))
            .and_then(Value::as_object)
            .is_some_and(|overrides| !overrides.is_empty())
        {
            JSCalendarProperty::RecurrenceOverrides
        } else {
            return Ok(());
        };
        Err(SetError::invalid_properties()
            .with_properties([JSCalendarProperty::RecurrenceId, conflict])
            .with_description(concat!(
                "recurrenceId cannot be set together with ",
                "recurrenceRule or recurrenceOverrides."
            )))
    }

    fn time_zone(&self) -> Option<Tz> {
        self.get(&Key::Property(JSCalendarProperty::TimeZone))
            .and_then(|tz| tz.as_str())
            .and_then(|tz| Tz::from_str(tz.as_ref()).ok())
    }

    fn set_utc_start(&mut self, start: i64, tz: Tz) -> Result<(), PatchError> {
        let start = Timestamp::from_second(start)
            .map(|start| tz.from_timestamp(start).naive_timestamp())
            .map_err(|_| {
                SetError::invalid_properties()
                    .with_property(JSCalendarProperty::UtcStart)
                    .with_description("Invalid utcStart value.")
            })?;
        self.insert(
            Key::Property(JSCalendarProperty::Start),
            Value::Element(JSCalendarValue::DateTime(JSCalendarDateTime::new(
                start, true,
            ))),
        );
        Ok(())
    }

    fn set_utc_end(&mut self, end: i64, utc_start: Option<i64>, tz: Tz) -> Result<(), PatchError> {
        let start = match utc_start {
            Some(start) => start,
            None => self
                .get(&Key::Property(JSCalendarProperty::Start))
                .and_then(Value::as_element)
                .and_then(|start| match start {
                    JSCalendarValue::DateTime(start) => tz.resolve_local(start.timestamp),
                    _ => None,
                })
                .ok_or_else(|| {
                    SetError::invalid_properties()
                        .with_property(JSCalendarProperty::UtcEnd)
                        .with_description("utcEnd requires the event to have a start.")
                })?,
        };
        if end < start {
            return Err(SetError::invalid_properties()
                .with_properties([JSCalendarProperty::UtcStart, JSCalendarProperty::UtcEnd])
                .with_description("utcEnd cannot be before the start of the event."));
        }
        self.insert(
            Key::Property(JSCalendarProperty::Duration),
            Value::Element(JSCalendarValue::Duration(
                ICalendarDuration::between_timestamps(start, end, tz),
            )),
        );
        Ok(())
    }
}

pub(super) trait AlertAcknowledgement {
    fn acknowledged_alert_pointer(
        &self,
        pointer: &JsonPointer<JSCalendarProperty<Id>>,
    ) -> Option<JsonPointer<JSCalendarProperty<Id>>>;

    fn overrides_alerts(&self, recurrence_id: &Key<'_, JSCalendarProperty<Id>>) -> Option<bool>;

    fn into_acknowledged(self) -> Self;
}

impl AlertAcknowledgement for Value<'_, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>> {
    fn acknowledged_alert_pointer(
        &self,
        pointer: &JsonPointer<JSCalendarProperty<Id>>,
    ) -> Option<JsonPointer<JSCalendarProperty<Id>>> {
        match pointer.as_slice() {
            [
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::RecurrenceOverrides)),
                JsonPointerItem::Key(recurrence_id),
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::Pointer(alert_pointer))),
            ] if alert_pointer.is_acknowledgement()
                && matches!(
                    recurrence_id,
                    Key::Property(JSCalendarProperty::DateTime(_))
                )
                && self.overrides_alerts(recurrence_id) != Some(true) =>
            {
                Some(alert_pointer.clone())
            }
            _ => None,
        }
    }

    fn overrides_alerts(&self, recurrence_id: &Key<'_, JSCalendarProperty<Id>>) -> Option<bool> {
        self.as_object_and_get(&Key::Property(JSCalendarProperty::RecurrenceOverrides))
            .and_then(|overrides| overrides.as_object_and_get(recurrence_id))
            .and_then(Value::as_object)
            .map(|instance| {
                instance.keys().any(|property| match property {
                    Key::Property(JSCalendarProperty::Alerts) => true,
                    Key::Property(JSCalendarProperty::Pointer(pointer)) => matches!(
                        pointer.first(),
                        Some(JsonPointerItem::Key(Key::Property(
                            JSCalendarProperty::Alerts
                        )))
                    ),
                    _ => false,
                })
            })
    }

    fn into_acknowledged(self) -> Self {
        if let Value::Str(text) = &self
            && let Some(acknowledged) = <JSCalendarValue<Id, BlobId> as Element>::try_parse::<
                JSCalendarProperty<Id>,
            >(
                &Key::Property(JSCalendarProperty::Acknowledged), text
            )
        {
            Value::Element(acknowledged)
        } else {
            self
        }
    }
}

pub(super) trait AcknowledgementPointer {
    fn is_acknowledgement(&self) -> bool;
}

impl AcknowledgementPointer for JsonPointer<JSCalendarProperty<Id>> {
    fn is_acknowledgement(&self) -> bool {
        matches!(
            self.as_slice(),
            [
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::Alerts)),
                JsonPointerItem::Key(_) | JsonPointerItem::Number(_),
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::Acknowledged)),
            ]
        )
    }
}
