/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{PartialDateTime, export::OutputBudget},
    icalendar::{
        ICalendar, ICalendarAction, ICalendarComponent, ICalendarComponentType, ICalendarDuration,
        ICalendarEntry, ICalendarParameter, ICalendarProperty, ICalendarRelated, ICalendarValue,
        ICalendarValueType,
    },
    jscalendar::{
        IGNORED_TRIGGER, JSCalendarId, JSCalendarProperty, JSCalendarType, JSCalendarValue,
        export::{ConvertedComponent, ExportContext},
        ext::JSCalendarMapExt,
    },
};
use ahash::{AHashMap, AHashSet};
use jmap_tools::{Key, Map, Value};

impl ICalendar {
    pub(super) fn export_alerts<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        parent: &mut ICalendarComponent,
        alerts: Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        uid: Option<&str>,
        without_text: &mut Vec<u32>,
        options: &mut ExportContext<'_, B>,
    ) {
        let mut alarms = Vec::new();
        let mut has_related_to = false;

        for (id, value) in alerts.into_vec() {
            let Value::Object(mut members) = value else {
                continue;
            };

            let mut conversions = ConvertedComponent::build(&mut members);
            let mut alarm = ICalendarComponent::new(ICalendarComponentType::VAlarm);
            let mut has_action = false;

            for (property, value) in members.into_vec() {
                match &property {
                    Key::Property(JSCalendarProperty::Action) => has_action = true,
                    Key::Property(JSCalendarProperty::RelatedTo) => {
                        has_related_to |= matches!(value, Value::Object(_));
                    }
                    _ => {}
                }
                alarm.import_alert_member(property, value, &mut conversions, &mut options.output);
            }

            if let Some(conversions) = conversions {
                alarm = conversions.apply_conversions(alarm, self, &mut options.output);
            }

            if !alarm.entries.is_empty() {
                if !has_action && !alarm.has_property(&ICalendarProperty::Action) {
                    alarm.entries.push(
                        ICalendarEntry::new(ICalendarProperty::Action)
                            .with_value(ICalendarValue::Action(ICalendarAction::Display)),
                    );
                }
                if !alarm.has_property(&ICalendarProperty::Trigger) {
                    alarm.entries.push(
                        ICalendarEntry::new(ICalendarProperty::Trigger)
                            .with_value(ICalendarDuration::default()),
                    );
                }
                alarm.entries.push(
                    ICalendarEntry::new(ICalendarProperty::Jsid).with_value(id.into_string()),
                );
                alarms.push(alarm);
            }
        }

        if has_related_to {
            alarms.relate_by_uid(uid.unwrap_or_default(), &mut options.output);
        }

        for alarm in alarms {
            let needs_text = alarm.missing_alarm_text();
            let alarm_id = self.push_component(alarm);
            if needs_text {
                without_text.push(alarm_id);
            }
            parent.component_ids.push(alarm_id);
        }
    }

    pub(super) fn add_alarm_texts(
        &mut self,
        alarm_ids: Vec<u32>,
        text: &str,
        output: &mut OutputBudget,
    ) {
        for alarm_id in alarm_ids {
            if let Some(alarm) = self.components.get_mut(alarm_id as usize) {
                alarm.add_alarm_text(text, output);
            }
        }
    }
}

impl ICalendarEntry {
    fn ignored_trigger() -> Self {
        ICalendarEntry::new(ICalendarProperty::Trigger)
            .with_param(ICalendarParameter::value(ICalendarValueType::DateTime))
            .with_param(ICalendarParameter::derived(true))
            .with_value(PartialDateTime::from_utc_timestamp(IGNORED_TRIGGER))
    }
}

trait RelatedAlarms {
    fn relate_by_uid(&mut self, parent_uid: &str, output: &mut OutputBudget);
}

impl RelatedAlarms for [ICalendarComponent] {
    fn relate_by_uid(&mut self, parent_uid: &str, output: &mut OutputBudget) {
        let related_ids = self
            .iter()
            .flat_map(|alarm| alarm.properties(&ICalendarProperty::RelatedTo))
            .filter_map(|related_to| related_to.values.first())
            .filter_map(ICalendarValue::as_text)
            .map(str::to_string)
            .collect::<AHashSet<_>>();
        for alarm in self.iter_mut() {
            if !alarm.has_property(&ICalendarProperty::Uid)
                && let Some(alarm_uid) = alarm
                    .jsid()
                    .filter(|jsid| related_ids.contains(*jsid))
                    .and_then(|jsid| output.component_uid(parent_uid, jsid))
            {
                alarm
                    .entries
                    .push(ICalendarEntry::new(ICalendarProperty::Uid).with_value(alarm_uid));
            }
        }

        let mut uids = AHashMap::new();
        for alarm in self.iter() {
            if let (Some(jsid), Some(uid)) = (alarm.jsid(), alarm.uid()) {
                uids.entry(jsid.to_string())
                    .or_insert_with(|| uid.to_string());
            }
        }
        for related_to in self
            .iter_mut()
            .flat_map(|alarm| alarm.properties_mut(&ICalendarProperty::RelatedTo))
        {
            if let Some(ICalendarValue::Text(related_to)) = related_to.values.first_mut()
                && let Some(uid) = uids.get(related_to.as_str())
                && output.take(uid.len())
            {
                *related_to = uid.clone();
            }
        }
    }
}

impl ICalendarComponent {
    fn import_alert_member<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        property: Key<'_, JSCalendarProperty<I>>,
        value: Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) {
        match (property, value) {
            (Key::Property(JSCalendarProperty::Type | JSCalendarProperty::ICalendar), _) => {}
            (
                Key::Property(JSCalendarProperty::Acknowledged),
                Value::Element(JSCalendarValue::DateTime(dt)),
            ) => {
                self.entries.push(
                    ICalendarEntry::new(ICalendarProperty::Acknowledged)
                        .with_value(PartialDateTime::from_utc_timestamp(dt.timestamp))
                        .import_converted(&[JSCalendarProperty::Acknowledged], conversions, output),
                );
            }
            (
                Key::Property(JSCalendarProperty::Action),
                Value::Element(JSCalendarValue::AlertAction(action)),
            ) => {
                self.entries.push(
                    ICalendarEntry::new(ICalendarProperty::Action)
                        .with_value(ICalendarValue::Action(action.into()))
                        .import_converted(&[JSCalendarProperty::Action], conversions, output),
                );
            }
            (Key::Property(JSCalendarProperty::RelatedTo), Value::Object(obj)) => {
                self.import_relations(obj, conversions, output);
            }
            (Key::Property(JSCalendarProperty::Trigger), Value::Object(obj))
                if obj.is_type_or_untyped(&[
                    JSCalendarType::OffsetTrigger,
                    JSCalendarType::AbsoluteTrigger,
                ]) =>
            {
                self.import_trigger(obj, conversions, output);
            }
            (Key::Property(JSCalendarProperty::Trigger), Value::Object(obj)) => {
                if self.insert_jsprop(
                    output,
                    &[JSCalendarProperty::Trigger::<I>.to_string().as_ref()],
                    Value::Object(obj),
                ) {
                    self.entries.push(ICalendarEntry::ignored_trigger());
                }
            }
            (property, value) => {
                self.insert_jsprop(output, &[property.to_string().as_ref()], value);
            }
        }
    }

    fn import_trigger<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        trigger: Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) {
        let mut offset = None;
        let mut relative_to = None;
        let mut when = None;

        for (key, value) in trigger.into_vec() {
            match (key, value) {
                (
                    Key::Property(JSCalendarProperty::Offset),
                    Value::Element(JSCalendarValue::Duration(value)),
                ) => {
                    offset = Some(value);
                }
                (
                    Key::Property(JSCalendarProperty::RelativeTo),
                    Value::Element(JSCalendarValue::RelativeTo(value)),
                ) => {
                    relative_to = Some(value);
                }
                (
                    Key::Property(JSCalendarProperty::When),
                    Value::Element(JSCalendarValue::DateTime(value)),
                ) => {
                    when = Some(value);
                }
                (Key::Property(JSCalendarProperty::Type), _) => {}
                (key, value) => {
                    self.insert_jsprop(
                        output,
                        &[
                            JSCalendarProperty::Trigger::<I>.to_string().as_ref(),
                            key.to_string().as_ref(),
                        ],
                        value,
                    );
                }
            }
        }

        if let Some(when) = when {
            if let Some(relative_to) = relative_to {
                self.insert_jsprop::<I, B>(
                    output,
                    &[
                        JSCalendarProperty::Trigger::<I>.to_string().as_ref(),
                        JSCalendarProperty::RelativeTo::<I>.to_string().as_ref(),
                    ],
                    Value::Element(JSCalendarValue::RelativeTo(relative_to)),
                );
            }
            self.entries.push(
                ICalendarEntry::new(ICalendarProperty::Trigger)
                    .with_param(ICalendarParameter::value(ICalendarValueType::DateTime))
                    .with_value(PartialDateTime::from_utc_timestamp(when.timestamp))
                    .import_converted(
                        &[JSCalendarProperty::Trigger, JSCalendarProperty::When],
                        conversions,
                        output,
                    ),
            );
        } else if let Some(offset) = offset {
            self.entries.push(
                ICalendarEntry::new(ICalendarProperty::Trigger)
                    .with_param_opt(relative_to.map(|relative_to| {
                        ICalendarParameter::related(ICalendarRelated::from(relative_to))
                    }))
                    .with_value(offset)
                    .import_converted(
                        &[JSCalendarProperty::Trigger, JSCalendarProperty::Offset],
                        conversions,
                        output,
                    ),
            );
        }
    }

    fn missing_alarm_text(&self) -> bool {
        match self
            .property(&ICalendarProperty::Action)
            .and_then(|entry| entry.values.first())
        {
            Some(ICalendarValue::Action(ICalendarAction::Display)) => {
                !self.has_property(&ICalendarProperty::Description)
            }
            Some(ICalendarValue::Action(ICalendarAction::Email)) => {
                !self.has_property(&ICalendarProperty::Description)
                    || !self.has_property(&ICalendarProperty::Summary)
            }
            _ => false,
        }
    }

    fn add_alarm_text(&mut self, text: &str, output: &mut OutputBudget) {
        let is_email = matches!(
            self.property(&ICalendarProperty::Action)
                .and_then(|entry| entry.values.first()),
            Some(ICalendarValue::Action(ICalendarAction::Email))
        );
        if !self.has_property(&ICalendarProperty::Description) && output.take(text.len()) {
            self.entries.push(
                ICalendarEntry::new(ICalendarProperty::Description)
                    .with_param(ICalendarParameter::derived(true))
                    .with_value(text.to_string()),
            );
        }
        if is_email && !self.has_property(&ICalendarProperty::Summary) && output.take(text.len()) {
            self.entries.push(
                ICalendarEntry::new(ICalendarProperty::Summary)
                    .with_param(ICalendarParameter::derived(true))
                    .with_value(text.to_string()),
            );
        }
    }
}
