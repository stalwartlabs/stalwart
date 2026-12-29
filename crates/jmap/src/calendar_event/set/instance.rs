/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::patch::{AcknowledgementPointer, AlertAcknowledgement};
use crate::{
    api::metadata::MetadataPatches,
    calendar_event::{
        CalendarSyntheticId, EventInstances, EventValue, JSCalendarEntries,
        error::EventRejection,
        lossless::LosslessOccurrence,
        occurrence::{OccurrenceEntry, SeparateOccurrences},
        server_set::{BlobProperties, TrackedValues},
        validate::{InstanceMetadata, InstanceView},
    },
};
use calcard::{
    common::timezone::{NominalDuration, Tz, ZonedDateTime},
    icalendar::{ICalendar, ICalendarDuration, ICalendarProperty},
    jscalendar::{JSCalendar, JSCalendarDateTime, JSCalendarProperty, JSCalendarValue},
};
use groupware::calendar::{
    CalendarEventData,
    expand::{CalendarEventExpansion, ComponentRecurrenceId, LocalTimeResolver, RecurrenceKey},
    index::ICalendarObjectUid,
    rights::EventChanges,
};
use jmap_proto::{
    error::set::SetError,
    method::set::SetResponse,
    object::{JmapObject, calendar_event},
};
use jmap_tools::{JsonPointerHandler, Key, Map, Value};
use std::str::FromStr;
use store::ahash::AHashSet;
use types::{blob::BlobId, id::Id};

pub(super) struct EventUpdates<'x> {
    pub(super) pending: Vec<EventUpdate<'x>>,
    failed: Vec<u32>,
}

pub(super) struct EventUpdate<'x> {
    pub(super) document_id: u32,
    ops: EventOps<'x>,
}

enum EventOps<'x> {
    Base {
        id: Id,
        patch: EventValue<'x>,
        metadata: Option<MetadataPatches>,
    },
    Instances(Vec<InstanceOp<'x>>),
}

pub(super) enum EventOp<'x> {
    Base {
        id: Id,
        patch: EventValue<'x>,
        metadata: Option<MetadataPatches>,
    },
    Instance(InstanceOp<'x>),
}

pub(super) struct InstanceOp<'x> {
    pub(super) id: Id,
    pub(super) recurrence_key: RecurrenceKey,
    pub(super) target: Option<InstanceTarget>,
    pub(super) action: InstanceAction<'x>,
}

pub(super) enum InstanceAction<'x> {
    Update {
        patch: EventValue<'x>,
        server_set: Option<InstanceServerSet>,
    },
    Destroy,
}

pub(super) struct InstanceServerSet {
    pub(super) recurrence_id: i64,
    pub(super) client: TrackedValues,
    pub(super) before: TrackedValues,
    pub(super) blob_properties: BlobProperties,
}

pub(super) struct InstanceTarget {
    comp_id: u32,
    is_override: bool,
    recurrence_id: i64,
    recurrence_id_naive: i64,
    start_naive: i64,
    start: Option<ZonedDateTime>,
    duration: i64,
}

pub(super) enum InstancePlan {
    Instances,
    BaseEvent,
    DestroyEvent(Id),
    DestroyOccurrences,
    Nothing,
}

enum InstanceResolution {
    Instance(InstanceTarget),
    BaseEvent,
    ThisAndFuture,
    NotFound,
}

impl<'x> EventUpdates<'x> {
    pub(super) fn with_capacity(capacity: usize) -> Self {
        EventUpdates {
            pending: Vec::with_capacity(capacity),
            failed: Vec::new(),
        }
    }

    pub(super) fn push(
        &mut self,
        has_synthetic_ids: bool,
        op: EventOp<'x>,
        response: &mut SetResponse<calendar_event::CalendarEvent>,
    ) {
        let document_id = op.id().document_id();
        if self.failed.contains(&document_id) {
            op.fail(response, EventRejection::MixedBaseAndInstances);
            return;
        }
        let index = has_synthetic_ids
            .then(|| {
                self.pending
                    .iter()
                    .position(|update| update.document_id == document_id)
            })
            .flatten();
        let Some(index) = index else {
            self.pending.push(EventUpdate {
                document_id,
                ops: op.into_ops(),
            });
            return;
        };

        let is_base_op = matches!(op, EventOp::Base { .. });
        if matches!(self.pending[index].ops, EventOps::Base { .. }) != is_base_op {
            self.failed.push(document_id);
            self.pending
                .remove(index)
                .fail(response, EventRejection::MixedBaseAndInstances);
            op.fail(response, EventRejection::MixedBaseAndInstances);
        } else if is_base_op {
            response.not_updated.append(
                op.id(),
                SetError::invalid_properties()
                    .with_property(JSCalendarProperty::Id)
                    .with_description("Duplicate event id."),
            );
        } else if let (EventOps::Instances(instances), EventOp::Instance(instance)) =
            (&mut self.pending[index].ops, op)
        {
            instances.push(instance);
        }
    }
}

impl<'x> EventUpdate<'x> {
    pub(super) fn base_id(&self) -> Option<Id> {
        match &self.ops {
            EventOps::Base { id, .. } => Some(*id),
            EventOps::Instances(_) => None,
        }
    }

    pub(super) fn base_patch(&self) -> Option<&EventValue<'x>> {
        match &self.ops {
            EventOps::Base { patch, .. } => Some(patch),
            EventOps::Instances(_) => None,
        }
    }

    pub(super) fn is_empty_base_update(&self) -> bool {
        match &self.ops {
            EventOps::Base { id, patch, .. } => patch
                .as_object()
                .is_some_and(|patch| calendar_event::CalendarEvent::is_empty_update(patch, *id)),
            EventOps::Instances(_) => false,
        }
    }

    pub(super) fn take_base_patch(&mut self) -> EventValue<'x> {
        match &mut self.ops {
            EventOps::Base { patch, .. } => std::mem::take(patch),
            EventOps::Instances(_) => EventValue::Null,
        }
    }

    pub(super) fn take_metadata(&mut self) -> Option<MetadataPatches> {
        match &mut self.ops {
            EventOps::Base { metadata, .. } => metadata.take(),
            EventOps::Instances(_) => None,
        }
    }

    pub(super) fn has_instances(&self) -> bool {
        matches!(&self.ops, EventOps::Instances(instances) if !instances.is_empty())
    }

    pub(super) fn per_user_patch_changes(&self) -> Option<EventChanges> {
        match &self.ops {
            EventOps::Base { patch, .. } => EventChanges::from_per_user_patch(patch),
            EventOps::Instances(instances) => {
                let mut changes = EventChanges::default();
                for instance in instances {
                    let InstanceAction::Update { patch, .. } = &instance.action else {
                        return None;
                    };
                    if !EventChanges::from_per_user_patch(patch)?.is_empty() {
                        changes.insert_per_user();
                    }
                }
                Some(changes)
            }
        }
    }

    pub(super) fn instances_mut(&mut self) -> &mut [InstanceOp<'x>] {
        match &mut self.ops {
            EventOps::Instances(instances) => instances.as_mut_slice(),
            EventOps::Base { .. } => &mut [],
        }
    }

    pub(super) fn track_instance_values(
        &mut self,
        previous_event: &ICalendar,
        is_stored_blob_id: impl Fn(&BlobId) -> bool,
    ) {
        for instance in self.instances_mut() {
            let Some(recurrence_id) = instance.target.as_ref().map(|target| target.recurrence_id)
            else {
                continue;
            };
            if let InstanceAction::Update { patch, server_set } = &mut instance.action {
                *server_set = Some(InstanceServerSet {
                    recurrence_id,
                    client: TrackedValues::from_patch(patch),
                    before: TrackedValues::default()
                        .with_component(previous_event.instance_component(recurrence_id)),
                    blob_properties: BlobProperties::from_patch(patch, &is_stored_blob_id),
                });
            }
        }
    }

    pub(super) fn fail(
        &self,
        response: &mut SetResponse<calendar_event::CalendarEvent>,
        err: impl Into<SetError<JSCalendarProperty<Id>>>,
    ) {
        match &self.ops {
            EventOps::Base { id, .. } => response.not_updated.append(*id, err.into()),
            EventOps::Instances(instances) => {
                let err = err.into();
                for instance in instances {
                    instance.fail(response, err.clone());
                }
            }
        }
    }

    pub(super) fn succeed(&self, response: &mut SetResponse<calendar_event::CalendarEvent>) {
        match &self.ops {
            EventOps::Base { id, .. } => response.updated.append(*id, None),
            EventOps::Instances(instances) => {
                for instance in instances {
                    match instance.action {
                        InstanceAction::Destroy => response.destroyed.push(instance.id),
                        InstanceAction::Update { .. } => response.updated.append(instance.id, None),
                    }
                }
            }
        }
    }

    pub(super) fn plan_instances(
        &mut self,
        data: &CalendarEventData,
        response: &mut SetResponse<calendar_event::CalendarEvent>,
    ) -> InstancePlan {
        let EventOps::Instances(instances) = &mut self.ops else {
            return InstancePlan::BaseEvent;
        };
        let mut recurrence_keys = instances
            .iter()
            .map(|instance| instance.recurrence_key)
            .collect::<AHashSet<_>>();
        let expansions = data
            .expand_from_ids(&mut recurrence_keys, Tz::UTC)
            .unwrap_or_default();
        let uid = data.event.object_uid();
        let mut has_base_event = false;

        instances.retain_mut(|instance| {
            let mut matches = expansions
                .iter()
                .filter(|expansion| expansion.recurrence_key() == Some(instance.recurrence_key));
            let resolution = match (matches.next(), matches.next()) {
                (Some(expansion), None) => InstanceTarget::resolve(expansion, data, uid),
                _ => InstanceResolution::NotFound,
            };

            match resolution {
                InstanceResolution::Instance(target) => {
                    instance.target = Some(target);
                    true
                }
                InstanceResolution::BaseEvent => {
                    has_base_event = true;
                    true
                }
                InstanceResolution::ThisAndFuture => {
                    instance.fail(
                        response,
                        SetError::invalid_properties()
                            .with_property(JSCalendarProperty::Id)
                            .with_description(concat!(
                                "Occurrences of a this-and-future change cannot be ",
                                "modified individually."
                            )),
                    );
                    false
                }
                InstanceResolution::NotFound => {
                    instance.fail(response, SetError::not_found());
                    false
                }
            }
        });

        let destroys_every_component = instances
            .iter()
            .all(|instance| matches!(instance.action, InstanceAction::Destroy))
            && data
                .event
                .components
                .iter()
                .enumerate()
                .filter(|(_, component)| component.component_type.is_scheduling_object())
                .all(|(comp_id, component)| {
                    (has_base_event && !component.is_recurrence_override())
                        || instances
                            .iter()
                            .any(|instance| instance.destroys_component(comp_id))
                });

        if has_base_event {
            if instances.len() > 1 {
                if destroys_every_component {
                    return InstancePlan::DestroyOccurrences;
                }
                self.fail(response, EventRejection::MixedBaseAndInstances);
                return InstancePlan::Nothing;
            }

            let Some(instance) = instances.pop() else {
                return InstancePlan::Nothing;
            };
            return match instance.action {
                InstanceAction::Destroy => InstancePlan::DestroyEvent(instance.id),
                InstanceAction::Update { patch, .. } => {
                    self.ops = EventOps::Base {
                        id: instance.id,
                        patch,
                        metadata: None,
                    };
                    InstancePlan::BaseEvent
                }
            };
        }

        if instances.is_empty() {
            InstancePlan::Nothing
        } else if destroys_every_component {
            InstancePlan::DestroyOccurrences
        } else {
            InstancePlan::Instances
        }
    }

    pub(super) fn apply_instances(
        &mut self,
        js_calendar_group: &mut JSCalendar<'x, Id, BlobId>,
        metadata: &InstanceMetadata<'_>,
        response: &mut SetResponse<calendar_event::CalendarEvent>,
    ) -> bool {
        let EventOps::Instances(instances) = &mut self.ops else {
            return false;
        };
        let Some(js_calendar_event) = js_calendar_group.first_entry() else {
            for instance in instances.iter() {
                instance.fail(response, EventRejection::MissingEntry);
            }
            return false;
        };
        let tz = js_calendar_event
            .get(&Key::Property(JSCalendarProperty::TimeZone))
            .and_then(|tz| tz.as_str())
            .and_then(|tz| Tz::from_str(tz.as_ref()).ok())
            .unwrap_or(Tz::UTC);
        let base_duration = js_calendar_event
            .get(&Key::Property(JSCalendarProperty::Duration))
            .and_then(Value::as_element)
            .and_then(|duration| match duration {
                JSCalendarValue::Duration(duration) => duration.to_nominal(),
                _ => None,
            })
            .unwrap_or(NominalDuration::new(0, 0));
        let entries = js_calendar_group.entries_mut();
        let occurrences = SeparateOccurrences::new(entries);

        instances.retain_mut(|instance| {
            let Some(target) = instance.target.take() else {
                return false;
            };
            if target.is_override
                && let Some(occurrence) = occurrences.find(entries, target.recurrence_id)
            {
                let Some(patch) = instance.take_patch() else {
                    *occurrence = Value::Null;
                    return true;
                };
                return match occurrence.patched_occurrence(
                    patch,
                    metadata,
                    instance.id,
                    target.recurrence_id_naive,
                ) {
                    Ok(patched) => {
                        *occurrence = patched;
                        true
                    }
                    Err(err) => {
                        instance.fail(response, err);
                        false
                    }
                };
            }
            let Some(js_calendar_event) = entries.first_mut() else {
                return false;
            };
            let key = match target.find_override(js_calendar_event, tz) {
                Some(key) => key,
                None if !target.is_override => {
                    JSCalendarDateTime::new(target.recurrence_id_naive, true)
                }
                None => {
                    instance.fail(
                        response,
                        SetError::invalid_properties()
                            .with_property(JSCalendarProperty::RecurrenceOverrides)
                            .with_description(
                                "Failed to resolve the recurrence id of this instance.",
                            ),
                    );
                    return false;
                }
            };

            match target.apply(
                js_calendar_event,
                key,
                base_duration,
                metadata,
                instance.take_patch(),
                instance.id,
            ) {
                Ok(_) => true,
                Err(err) => {
                    instance.fail(response, err);
                    false
                }
            }
        });
        js_calendar_group.retain_entries(|entry| !entry.is_null());

        !instances.is_empty()
    }
}

pub(in crate::calendar_event) trait DestroyedOccurrences {
    fn is_destroyed_by(&self, document_id: u32, occurrences: &[Id]) -> bool;
}

impl DestroyedOccurrences for CalendarEventData {
    fn is_destroyed_by(&self, document_id: u32, occurrences: &[Id]) -> bool {
        let instances = occurrences
            .iter()
            .filter(|id| id.document_id() == document_id)
            .filter_map(|id| {
                Some(InstanceOp {
                    id: *id,
                    recurrence_key: id.recurrence_key()?,
                    target: None,
                    action: InstanceAction::Destroy,
                })
            })
            .collect();
        matches!(
            EventUpdate {
                document_id,
                ops: EventOps::Instances(instances),
            }
            .plan_instances(self, &mut SetResponse::default()),
            InstancePlan::DestroyEvent(_) | InstancePlan::DestroyOccurrences
        )
    }
}

impl<'x> EventOp<'x> {
    pub(super) fn id(&self) -> Id {
        match self {
            EventOp::Base { id, .. } => *id,
            EventOp::Instance(instance) => instance.id,
        }
    }

    fn into_ops(self) -> EventOps<'x> {
        match self {
            EventOp::Base {
                id,
                patch,
                metadata,
            } => EventOps::Base {
                id,
                patch,
                metadata,
            },
            EventOp::Instance(instance) => EventOps::Instances(vec![instance]),
        }
    }

    pub(super) fn fail(
        &self,
        response: &mut SetResponse<calendar_event::CalendarEvent>,
        err: impl Into<SetError<JSCalendarProperty<Id>>>,
    ) {
        match self {
            EventOp::Base { id, .. } => response.not_updated.append(*id, err.into()),
            EventOp::Instance(instance) => instance.fail(response, err),
        }
    }
}

impl<'x> InstanceOp<'x> {
    pub(super) fn fail(
        &self,
        response: &mut SetResponse<calendar_event::CalendarEvent>,
        err: impl Into<SetError<JSCalendarProperty<Id>>>,
    ) {
        match self.action {
            InstanceAction::Destroy => response.not_destroyed.append(self.id, err.into()),
            InstanceAction::Update { .. } => response.not_updated.append(self.id, err.into()),
        }
    }

    fn destroys_component(&self, comp_id: usize) -> bool {
        matches!(self.action, InstanceAction::Destroy)
            && self
                .target
                .as_ref()
                .is_some_and(|target| target.is_override && target.comp_id as usize == comp_id)
    }

    fn take_patch(&mut self) -> Option<EventValue<'x>> {
        match &mut self.action {
            InstanceAction::Update { patch, .. } => Some(std::mem::take(patch)),
            InstanceAction::Destroy => None,
        }
    }

    pub(super) fn take_server_set(&mut self) -> Option<InstanceServerSet> {
        match &mut self.action {
            InstanceAction::Update { server_set, .. } => server_set.take(),
            InstanceAction::Destroy => None,
        }
    }
}

impl InstanceTarget {
    fn resolve(
        expansion: &CalendarEventExpansion,
        data: &CalendarEventData,
        uid: Option<&str>,
    ) -> InstanceResolution {
        let Some(component) = data.event.components.get(expansion.comp_id as usize) else {
            return InstanceResolution::NotFound;
        };
        if component
            .property(&ICalendarProperty::Uid)
            .and_then(|entry| entry.values.first())
            .and_then(|value| value.as_text())
            .is_some_and(|value| uid.is_some_and(|uid| uid != value))
        {
            return InstanceResolution::NotFound;
        }

        let is_override = component.is_recurrence_override();
        if !is_override && !component.is_recurrent() {
            return InstanceResolution::BaseEvent;
        }

        if is_override && expansion.own_recurrence_id.is_none() {
            return if data
                .component_tz(expansion.comp_id)
                .and_then(|component_tz| component.recurrence_id(component_tz))
                .is_none()
            {
                InstanceResolution::NotFound
            } else {
                InstanceResolution::ThisAndFuture
            };
        }
        let recurrence_id = expansion.recurrence_id();

        InstanceResolution::Instance(InstanceTarget {
            comp_id: expansion.comp_id,
            is_override,
            recurrence_id: recurrence_id.utc,
            recurrence_id_naive: recurrence_id.naive,
            start_naive: expansion.start_naive,
            start: expansion
                .flags
                .resolve_start(expansion.start_tz, expansion.start_naive),
            duration: expansion.end - expansion.start,
        })
    }

    fn find_override(
        &self,
        js_calendar_event: &Value<'_, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>,
        tz: Tz,
    ) -> Option<JSCalendarDateTime> {
        js_calendar_event
            .as_object_and_get(&Key::Property(JSCalendarProperty::RecurrenceOverrides))?
            .as_object()?
            .keys()
            .filter_map(|key| match key {
                Key::Property(JSCalendarProperty::DateTime(date_time)) => Some(date_time),
                _ => None,
            })
            .find(|date_time| {
                date_time.timestamp == self.recurrence_id_naive
                    || tz.resolve_local(date_time.timestamp) == Some(self.recurrence_id)
            })
            .cloned()
    }

    fn apply<'x>(
        &self,
        js_calendar_event: &mut Value<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>,
        key: JSCalendarDateTime,
        base_duration: NominalDuration,
        metadata: &InstanceMetadata<'_>,
        patch: Option<Value<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>>,
        id: Id,
    ) -> Result<(), SetError<JSCalendarProperty<Id>>> {
        let invalid_event =
            || SetError::invalid_properties().with_description("Failed to parse stored event.");
        let key_timestamp = key.timestamp;
        let key = Key::Property(JSCalendarProperty::DateTime(key));

        let patch = match patch {
            Some(patch) => patch.into_object().ok_or_else(|| {
                SetError::invalid_properties()
                    .with_property(JSCalendarProperty::RecurrenceOverrides)
                    .with_description("Expected a patch object.")
            })?,
            None => {
                js_calendar_event
                    .as_object_mut()
                    .ok_or_else(invalid_event)?
                    .insert_or_get_mut(
                        Key::Property(JSCalendarProperty::RecurrenceOverrides),
                        Value::Object(Map::new()),
                    )
                    .as_object_mut()
                    .ok_or_else(invalid_event)?
                    .insert(
                        key,
                        Value::Object(Map::from(vec![(
                            Key::Property(JSCalendarProperty::Excluded),
                            Value::Bool(true),
                        )])),
                    );

                return Ok(());
            }
        };

        let redirects_acknowledgements = js_calendar_event.overrides_alerts(&key) != Some(true);
        let view = InstanceView {
            event: js_calendar_event.as_object().ok_or_else(invalid_event)?,
            metadata,
            id,
            recurrence_ids: [self.recurrence_id_naive, key_timestamp],
        };
        let mut overrides = Vec::with_capacity(patch.len());
        let mut acknowledgements = Vec::new();
        for (property, value) in patch.into_vec() {
            if !view.is_override_key(&property, &value)? {
                continue;
            }
            match property {
                Key::Property(JSCalendarProperty::Pointer(pointer))
                    if redirects_acknowledgements && pointer.is_acknowledgement() =>
                {
                    acknowledgements.push((pointer, value));
                }
                property => overrides.push((property, value)),
            }
        }

        view.event.assert_lossless_occurrence(&key, &overrides)?;

        for (pointer, value) in acknowledgements {
            if !js_calendar_event.patch_jptr(pointer.iter(), value) {
                return Err(SetError::invalid_patch()
                    .with_property(JSCalendarProperty::Pointer(pointer))
                    .with_description("Patch operation failed."));
            }
        }
        if overrides.is_empty() {
            return Ok(());
        }

        let instance = js_calendar_event
            .as_object_mut()
            .ok_or_else(invalid_event)?
            .insert_or_get_mut(
                Key::Property(JSCalendarProperty::RecurrenceOverrides),
                Value::Object(Map::new()),
            )
            .as_object_mut()
            .ok_or_else(invalid_event)?
            .insert_or_get_mut(key, Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(invalid_event)?;

        if self.start_naive != key_timestamp
            && !instance.contains_key(&Key::Property(JSCalendarProperty::Start))
        {
            instance.insert(
                Key::Property(JSCalendarProperty::Start),
                Value::Element(JSCalendarValue::DateTime(JSCalendarDateTime::new(
                    self.start_naive,
                    true,
                ))),
            );
        }
        let spans_base_duration = self.start.is_some_and(|start| {
            start
                .checked_add_nominal(base_duration)
                .is_some_and(|end| end.signed_duration_since(start).as_secs() == self.duration)
        });
        if !spans_base_duration
            && !instance.contains_key(&Key::Property(JSCalendarProperty::Duration))
        {
            instance.insert(
                Key::Property(JSCalendarProperty::Duration),
                Value::Element(JSCalendarValue::Duration(self.start.map_or_else(
                    || ICalendarDuration::from_seconds(self.duration),
                    |start| {
                        let start_timestamp = start.timestamp();
                        ICalendarDuration::between_timestamps(
                            start_timestamp,
                            start_timestamp + self.duration,
                            start.timezone(),
                        )
                    },
                ))),
            );
        }

        for (property, value) in overrides {
            instance.insert(property, value);
        }

        Ok(())
    }
}
