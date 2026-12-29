/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{PartialDateTime, budget::CopyBudget, jsprop::MAX_UNCHARGED_ID_LENGTH},
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarDuration, ICalendarEntry,
        ICalendarParameter, ICalendarParameterName, ICalendarParameterValue, ICalendarProperty,
        ICalendarRelated, ICalendarValue, timezone::TzResolver,
    },
    jscalendar::{
        JSCalendarDateTime, JSCalendarId, JSCalendarProperty, JSCalendarType, JSCalendarValue,
        import::{
            EntryState, ImportContext, ImportedMap, State, alarm_ids::AlarmIds, members::MemberId,
            params::ExtractParams,
        },
    },
};
use ahash::AHashMap;
use jmap_tools::{Key, Map, Value};
use std::{borrow::Cow, mem};

#[derive(Clone, Copy, Default)]
pub(super) struct TaskAnchors {
    start: bool,
    due: bool,
}

#[derive(Default)]
pub(super) struct Alarms {
    component_ids: Vec<u32>,
    ids: AlarmIds<'static>,
    has_relations: bool,
}

impl Alarms {
    pub(super) fn push(
        &mut self,
        component_id: u32,
        alarm: &mut ICalendarComponent,
        max_id_length: usize,
    ) {
        let mut jsid = None;
        for entry in &mut alarm.entries {
            match &entry.name {
                ICalendarProperty::RelatedTo => self.has_relations = true,
                ICalendarProperty::Jsid => {
                    jsid = mem::take(&mut entry.values)
                        .pop()
                        .and_then(ICalendarValue::into_text)
                        .filter(|jsid| jsid.is_member_id(max_id_length));
                }
                _ => {}
            }
        }
        self.ids.push(jsid);
        self.component_ids.push(component_id);
    }
}

impl ICalendar {
    pub(super) fn import_alarms<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        state: &mut State<I, B>,
        alarms: Alarms,
        tz_resolver: &TzResolver<String>,
        context: &mut ImportContext<'_, B>,
    ) {
        let ids = alarms.ids.into_ids();
        let jsids_by_uid = alarms.has_relations.then(|| {
            let mut jsids_by_uid = AHashMap::new();
            for (component_id, jsid) in alarms.component_ids.iter().zip(&ids) {
                if let Some(uid) = self
                    .components
                    .get(*component_id as usize)
                    .and_then(ICalendarComponent::uid)
                    && !jsids_by_uid.contains_key(uid)
                {
                    jsids_by_uid.insert(uid.to_string(), jsid.clone());
                }
            }
            jsids_by_uid
        });
        for (component_id, jsid) in alarms.component_ids.into_iter().zip(ids) {
            if let Some(jsids_by_uid) = &jsids_by_uid
                && let Some(alarm) = self.components.get_mut(component_id as usize)
            {
                alarm.relate_to_jsids(jsids_by_uid, &mut context.copy_budget);
            }

            let alert = self
                .take_jscalendar::<I, B>(tz_resolver, component_id, context)
                .into_object(&mut context.copy_budget);
            if let Some(alerts) = state.entries.object_mut(JSCalendarProperty::Alerts) {
                alerts.insert_unchecked(jsid, alert);
            }
        }
    }

    pub fn alarm_conversion(
        &self,
        component_id: u32,
    ) -> impl Fn(&ICalendarComponent) -> bool + use<> {
        let anchors = self
            .component_by_id(component_id)
            .filter(|component| component.component_type.is_todo())
            .zip(self.components.first())
            .map(|(task, calendar)| {
                TaskAnchors::new(&task.entries, &self.task_series(&calendar.component_ids))
            });
        move |alarm| anchors.is_none_or(|anchors| anchors.cover(alarm))
    }

    pub(super) fn task_series(&self, component_ids: &[u32]) -> Vec<(String, TaskAnchors)> {
        let tasks = || {
            component_ids
                .iter()
                .filter_map(|id| self.components.get(*id as usize))
                .filter(|component| component.component_type == ICalendarComponentType::VTodo)
        };
        if !tasks().any(|task| task.has_property(&ICalendarProperty::RecurrenceId)) {
            return Vec::new();
        }
        let mut series = tasks()
            .filter(|task| !task.has_property(&ICalendarProperty::RecurrenceId))
            .filter_map(|task| {
                Some((
                    task.uid()?.to_string(),
                    TaskAnchors::new(&task.entries, &[]),
                ))
            })
            .collect::<Vec<_>>();
        series.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        series
    }
}

impl ICalendarComponent {
    fn relate_to_jsids(
        &mut self,
        jsids_by_uid: &AHashMap<String, Cow<'static, str>>,
        copy_budget: &mut CopyBudget,
    ) {
        for value in self
            .entries
            .iter_mut()
            .filter(|entry| matches!(entry.name, ICalendarProperty::RelatedTo))
            .flat_map(|entry| &mut entry.values)
        {
            if let Some(jsid) = value.as_text().and_then(|uid| jsids_by_uid.get(uid))
                && (jsid.len() <= MAX_UNCHARGED_ID_LENGTH || copy_budget.take(jsid.len()))
            {
                *value = ICalendarValue::Text(jsid.to_string());
            }
        }
    }
}

impl TaskAnchors {
    pub(super) fn new(entries: &[ICalendarEntry], series: &[(String, TaskAnchors)]) -> Self {
        let mut has_start = false;
        let mut has_due = false;
        let mut has_duration = false;
        let mut has_recurrence_id = false;
        let mut uid = None;
        for entry in entries {
            let converts = || {
                matches!(
                    entry.values.first(),
                    Some(ICalendarValue::PartialDateTime(value))
                        if value.has_date() && value.to_date_time().is_some()
                )
            };
            match entry.name {
                ICalendarProperty::Dtstart => has_start |= converts(),
                ICalendarProperty::Due => has_due |= converts(),
                ICalendarProperty::RecurrenceId => has_recurrence_id |= converts(),
                ICalendarProperty::Duration => {
                    has_duration |=
                        matches!(entry.values.first(), Some(ICalendarValue::Duration(_)));
                }
                ICalendarProperty::Uid => {
                    uid = entry.values.first().and_then(ICalendarValue::as_text);
                }
                _ => {}
            }
        }
        if !has_recurrence_id {
            return Self {
                start: has_start,
                due: has_due,
            };
        }
        match uid.and_then(|uid| {
            series
                .binary_search_by(|(series_uid, _)| series_uid.as_str().cmp(uid))
                .ok()
                .and_then(|position| series.get(position))
        }) {
            Some((_, master)) => Self {
                start: has_start || master.start,
                due: has_due || (master.due && !has_start && !has_duration),
            },
            None => Self {
                start: has_start || !has_due,
                due: has_due,
            },
        }
    }

    pub(super) fn cover(self, alarm: &ICalendarComponent) -> bool {
        alarm
            .entries
            .iter()
            .filter(|entry| {
                entry.name == ICalendarProperty::Trigger
                    && matches!(entry.values.first(), Some(ICalendarValue::Duration(_)))
            })
            .all(|trigger| {
                let related = trigger.params.iter().rev().find_map(|param| match param {
                    ICalendarParameter {
                        name: ICalendarParameterName::Related,
                        value: ICalendarParameterValue::Related(related),
                    } => Some(related),
                    _ => None,
                });
                match related {
                    Some(ICalendarRelated::End) => self.due,
                    _ => self.start,
                }
            })
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn import_offset_trigger(
        &mut self,
        entry: &mut EntryState,
        offset: ICalendarDuration,
    ) {
        let mut trigger: ImportedMap<I, B> = Map::from(vec![
            (
                Key::Property(JSCalendarProperty::Type),
                Value::Element(JSCalendarValue::Type(JSCalendarType::OffsetTrigger)),
            ),
            (
                Key::Property(JSCalendarProperty::Offset),
                Value::Element(JSCalendarValue::Duration(offset)),
            ),
        ]);
        trigger.extract_params(&mut entry.entry, &[ICalendarParameterName::Related]);
        self.convert(entry, JSCalendarProperty::Trigger, Value::Object(trigger));
    }

    pub(super) fn import_absolute_trigger(
        &mut self,
        entry: &mut EntryState,
        when: &PartialDateTime,
    ) {
        self.convert(
            entry,
            JSCalendarProperty::Trigger,
            Value::Object(Map::from(vec![
                (
                    Key::Property(JSCalendarProperty::Type),
                    Value::Element(JSCalendarValue::Type(JSCalendarType::AbsoluteTrigger)),
                ),
                (
                    Key::Property(JSCalendarProperty::When),
                    Value::Element(JSCalendarValue::DateTime(JSCalendarDateTime::utc(when))),
                ),
            ])),
        );
    }
}
