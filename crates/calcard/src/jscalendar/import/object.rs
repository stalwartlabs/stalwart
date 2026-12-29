/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{budget::CopyBudget, jsprop::text::IntoAsciiLowercase},
    icalendar::ICalendarComponentType,
    jscalendar::{
        JSCALENDAR_VERSION, JSCalendarDateTime, JSCalendarId, JSCalendarProperty, JSCalendarValue,
        ext::{JSCalendarObjectExt, JSCalendarValueExt},
        import::{
            ICalendarConvertedProperty, ImportedMap, ImportedValue, RecurrenceOverrides, State,
            participants::ParticipantExt,
        },
        overrides::{Inherited, OverrideDiff},
    },
};
use ahash::AHashMap;
use jmap_tools::{JsonPointerItem, Key, Map, Value};
use std::{collections::hash_map::Entry, mem};

impl<I: JSCalendarId, B: JSCalendarId> ICalendarConvertedProperty<I, B> {
    fn into_object(self) -> ImportedValue<I, B> {
        let mut object = Map::from(Vec::with_capacity(2));
        object.insert_unchecked(
            JSCalendarProperty::Name,
            Value::Str(self.name.into_string().into_ascii_lowercase().into()),
        );
        if let Some(params) = self.params.into_jscalendar_value() {
            object.insert_unchecked(JSCalendarProperty::Parameters, Value::Object(params));
        }
        if let Some(value_type) = self.value_type {
            object.insert_unchecked(
                JSCalendarProperty::ValueType,
                Value::Str(value_type.into_string().into_ascii_lowercase().into()),
            );
        }
        Value::Object(object)
    }
}

impl<I: JSCalendarId, B: JSCalendarId> RecurrenceOverrides<I, B> {
    fn insert_into(self, series: &mut ImportedMap<I, B>, copy_budget: &mut CopyBudget) {
        if self.0.is_empty() {
            return;
        }

        let overrides_key = Key::Property(JSCalendarProperty::RecurrenceOverrides);
        let mut overrides = match series.key_position(&overrides_key) {
            Some(position) => series.as_mut_vec().remove(position).1,
            None => Value::new_object(),
        };
        if let Value::Object(overrides) = &mut overrides {
            self.merge_into(overrides, series, copy_budget);
        }
        series.insert_unchecked(overrides_key, overrides);
    }

    fn merge_into(
        self,
        overrides: &mut ImportedMap<I, B>,
        series: &ImportedMap<I, B>,
        copy_budget: &mut CopyBudget,
    ) {
        let mut diff = OverrideDiff::with_budget(series, mem::take(copy_budget));
        let duration_key = Key::Property(JSCalendarProperty::Duration);
        let mut slots = overrides
            .as_vec()
            .iter()
            .enumerate()
            .filter_map(|(position, (key, value))| match key {
                Key::Property(JSCalendarProperty::DateTime(recurrence_id)) => Some((
                    *recurrence_id,
                    (
                        position,
                        value
                            .as_object()
                            .and_then(|period| period.lookup(&duration_key))
                            .cloned(),
                    ),
                )),
                _ => None,
            })
            .collect::<AHashMap<_, _>>();
        for (recurrence_id, instance) in self.0 {
            let inherited = instance.inherited();
            let instance = instance
                .into_object(copy_budget)
                .into_object()
                .unwrap_or_default();
            let mut patch = diff.diff(recurrence_id, instance, inherited);
            match slots.entry(recurrence_id) {
                Entry::Occupied(slot) => {
                    let (position, period_duration) = slot.get();
                    if inherited == Inherited::StartAndEnd
                        && let Some(duration) = period_duration
                    {
                        patch.upsert(duration_key.clone(), duration.clone());
                    }
                    if let Some((_, value)) = overrides.as_mut_vec().get_mut(*position) {
                        *value = Value::Object(patch);
                    }
                }
                Entry::Vacant(slot) => {
                    slot.insert((overrides.as_vec().len(), None));
                    overrides.insert_unchecked(
                        JSCalendarProperty::DateTime(recurrence_id),
                        Value::Object(patch),
                    );
                }
            }
        }
        *copy_budget = diff.into_budget();
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn into_object(mut self, copy_budget: &mut CopyBudget) -> ImportedValue<I, B> {
        if let Some(icalendar) = self.take_icalendar_object() {
            self.entries
                .insert(JSCalendarProperty::ICalendar, Value::Object(icalendar));
        }
        if self.has_dates {
            self.insert_time_zones();
        }
        if let Some(uid) = self.uid {
            self.entries
                .insert(JSCalendarProperty::Uid, Value::Str(uid.into()));
        }
        if !self.is_recurrence_instance
            && let Some(component_type) = self.component_type.to_jscalendar_type()
        {
            self.entries.insert(
                JSCalendarProperty::Type,
                Value::Element(JSCalendarValue::Type(component_type)),
            );
        }

        let mut object = Value::Object(self.entries.into_map());
        let (override_patches, patches): (Vec<_>, Vec<_>) =
            self.patch_objects.into_iter().partition(|(pointer, _)| {
                !self.recurrence_overrides.0.is_empty()
                    && matches!(
                        pointer.first(),
                        Some(JsonPointerItem::Key(Key::Property(
                            JSCalendarProperty::RecurrenceOverrides
                        )))
                    )
            });
        object.apply_jsprops(patches);
        if self.reads_owner_role
            && let Value::Object(participant) = &mut object
        {
            participant.convert_owner_role(self.has_owner_role);
        }
        if let Value::Object(series) = &mut object {
            self.recurrence_overrides.insert_into(series, copy_budget);
        }
        object.apply_jsprops(override_patches);

        object
    }

    fn take_icalendar_object(&mut self) -> Option<ImportedMap<I, B>> {
        let mut icalendar = Map::from(Vec::new());
        if !self.ical_converted_properties.is_empty() {
            let mut converted_properties =
                Map::from(Vec::with_capacity(self.ical_converted_properties.len()));
            for (converted_to, property) in mem::take(&mut self.ical_converted_properties) {
                converted_properties
                    .insert_unchecked(Key::Owned(converted_to), property.into_object());
            }
            icalendar.insert_unchecked(
                JSCalendarProperty::ConvertedProperties,
                Value::Object(converted_properties),
            );
        }
        if !self.ical_properties.is_empty() {
            icalendar.insert_unchecked(
                JSCalendarProperty::Properties,
                Value::Array(mem::take(&mut self.ical_properties)),
            );
        }
        if let Some(components) = self.ical_components.take() {
            icalendar.insert_unchecked(JSCalendarProperty::Components, components);
        }

        (!icalendar.is_empty() || self.map_component).then(|| {
            icalendar.insert_unchecked(
                JSCalendarProperty::Name,
                Value::Str(self.component_type.as_str().to_ascii_lowercase().into()),
            );
            icalendar
        })
    }

    fn insert_time_zones(&mut self) {
        if let Some(name) = self.tz_start.and_then(|tz| tz.name()) {
            self.entries
                .insert(JSCalendarProperty::TimeZone, Value::Str(name));
        }
        if self.tz_start.is_some()
            && self.tz_end != self.tz_start
            && let Some(name) = self.tz_end.and_then(|tz| tz.name())
        {
            self.entries
                .insert(JSCalendarProperty::EndTimeZone, Value::Str(name));
        }
        if let Some(recurrence_id) = self.recurrence_id {
            self.entries.insert(
                JSCalendarProperty::RecurrenceId,
                Value::Element(JSCalendarValue::DateTime(JSCalendarDateTime::local(
                    recurrence_id,
                ))),
            );
            if !self.is_recurrence_instance
                && let Some(name) = recurrence_id
                    .timezone()
                    .to_resolved()
                    .and_then(|tz| tz.name())
            {
                self.entries
                    .insert(JSCalendarProperty::RecurrenceIdTimeZone, Value::Str(name));
            }
        }
    }

    pub(super) fn into_root_object(
        self,
        copy_budget: &mut CopyBudget,
    ) -> Value<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>> {
        let has_version = matches!(
            self.component_type,
            ICalendarComponentType::VCalendar
                | ICalendarComponentType::VEvent
                | ICalendarComponentType::VTodo
        );
        let mut obj = self.into_object(copy_budget);
        if has_version && let Value::Object(map) = &mut obj {
            map.upsert(
                Key::Property(JSCalendarProperty::Version),
                Value::Str(JSCALENDAR_VERSION.into()),
            );
        }
        obj
    }

    fn inherited(&self) -> Inherited {
        if self.entries.contains(JSCalendarProperty::Start) {
            Inherited::Nothing
        } else if self.has_end {
            Inherited::Start
        } else {
            Inherited::StartAndEnd
        }
    }
}
