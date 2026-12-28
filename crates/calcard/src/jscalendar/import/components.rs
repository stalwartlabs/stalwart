/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::jsprop::{MAX_ID_LENGTH, text::IntoAsciiLowercase},
    icalendar::{
        ICalendar, ICalendarComponentType, ICalendarEntry, ICalendarProperty, ICalendarValue,
        timezone::TzResolver,
    },
    jscalendar::{
        ComponentUid, JSCalendarId, JSCalendarProperty, MAX_ICAL_COMPONENT_DEPTH,
        import::{
            EntryState, ImportContext, ImportedValue, State,
            alarms::{Alarms, TaskAnchors},
            members::MemberId,
        },
    },
};
use jmap_tools::Value;
use std::mem;
use uuid::fmt::Hyphenated;

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    fn remove_generated_uid(&mut self, parent_uid: &str) {
        let Some(jsid) = self
            .jsid
            .as_deref()
            .filter(|jsid| jsid.is_member_id(MAX_ID_LENGTH))
        else {
            return;
        };
        self.ical_properties.retain(|property| {
            !matches!(property.as_array(),
                Some([Value::Str(name), _, _, Value::Str(uid)])
                    if name == "uid"
                        && uid.len() == Hyphenated::LENGTH
                        && (uid == jsid
                            || (parent_uid.len() <= MAX_ID_LENGTH
                                && parent_uid.component_uid(jsid) == *uid)))
        });
    }
}

impl ICalendar {
    pub(super) fn import_components<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        state: &mut State<I, B>,
        component_ids: Vec<u32>,
        entries: &[ICalendarEntry],
        tz_resolver: &TzResolver<String>,
        context: &mut ImportContext<'_, B>,
    ) -> (Vec<State<I, B>>, Vec<u32>) {
        let calendar_object_count = if state.component_type == ICalendarComponentType::VCalendar {
            component_ids
                .iter()
                .filter_map(|id| self.components.get(*id as usize))
                .filter(|component| component.component_type.is_event_or_todo())
                .count()
        } else {
            0
        };
        let mut calendar_objects = Vec::with_capacity(calendar_object_count);
        let mut unsupported_ids = Vec::new();
        let mut alarms = Alarms::default();
        let mut task_anchors = None;
        let mut parent_uid = None;

        for component_id in component_ids {
            let Some(component) = self.components.get_mut(component_id as usize) else {
                continue;
            };
            match (&state.component_type, &component.component_type) {
                (
                    ICalendarComponentType::VCalendar,
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    calendar_objects.push(self.take_jscalendar(tz_resolver, component_id, context));
                }
                (
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                    ICalendarComponentType::Participant,
                ) => {
                    let participant = self.take_jscalendar(tz_resolver, component_id, context);
                    state.insert_component(
                        JSCalendarProperty::Participants,
                        participant,
                        &mut context.copy_budget,
                    );
                }
                (
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                    ICalendarComponentType::VLocation,
                ) => {
                    state.has_locations = true;
                    let mut location = self.take_jscalendar(tz_resolver, component_id, context);
                    location.remove_generated_uid(parent_uid.get_or_insert_with(|| {
                        entries
                            .iter()
                            .find(|entry| entry.name == ICalendarProperty::Uid)
                            .and_then(|entry| entry.values.first())
                            .and_then(ICalendarValue::as_text)
                            .unwrap_or_default()
                    }));
                    state.insert_component(
                        JSCalendarProperty::Locations,
                        location,
                        &mut context.copy_budget,
                    );
                }
                (ICalendarComponentType::VEvent, ICalendarComponentType::VAlarm) => {
                    alarms.push(component_id, component, context.max_id_length);
                }
                (ICalendarComponentType::VTodo, ICalendarComponentType::VAlarm)
                    if task_anchors
                        .get_or_insert_with(|| TaskAnchors::new(entries, &context.task_series))
                        .cover(component) =>
                {
                    alarms.push(component_id, component, context.max_id_length);
                }
                _ if context.include_ical_components && !component.is_iana_timezone() => {
                    unsupported_ids.push(component_id);
                }
                _ => {}
            }
        }

        self.import_alarms(state, alarms, tz_resolver, context);

        (calendar_objects, unsupported_ids)
    }

    pub(super) fn take_jcal_components<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        component_ids: Vec<u32>,
        depth: usize,
    ) -> ImportedValue<I, B> {
        let mut components = Vec::with_capacity(component_ids.len());
        for component_id in component_ids {
            let Some(component) = self.components.get_mut(component_id as usize) else {
                continue;
            };
            let name = mem::take(&mut component.component_type)
                .into_string()
                .into_ascii_lowercase();
            let entries = mem::take(&mut component.entries)
                .into_iter()
                .map(|entry| EntryState::new(entry, false).into_jcal())
                .collect();
            let component_ids = if depth < MAX_ICAL_COMPONENT_DEPTH {
                mem::take(&mut component.component_ids)
            } else {
                Vec::new()
            };
            components.push(Value::Array(vec![
                Value::Str(name.into()),
                Value::Array(entries),
                self.take_jcal_components(component_ids, depth + 1),
            ]));
        }
        Value::Array(components)
    }
}
