/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar::{MAX_USER_ALERTS, alarm::alerts::SnoozeAlarm},
    scheduling::{
        InstanceId, ItipError, ItipSnapshot, ItipSnapshots, RecurrenceId, inbound::MergeActions,
        recipient::series::Series,
    },
};
use calcard::icalendar::{
    ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarProperty,
    ICalendarStatus, ICalendarValue,
};

const APPLE_ALARM_UID: &str = "X-WR-ALARMUID";

trait RepeatedAlarm {
    fn is_repeated_alarm(&self) -> bool;
    fn to_repeated_alarm(&self) -> Self;
}

impl MergeActions {
    pub(super) fn add_instance(
        &mut self,
        ical: &ICalendar,
        alarm_source: Option<&ICalendarComponent>,
        itip_component: &ICalendarComponent,
        entries: Vec<ICalendarEntry>,
    ) -> Result<(), ItipError> {
        let is_cancelled = itip_component
            .property(&ICalendarProperty::Status)
            .and_then(|entry| entry.values.first())
            .is_some_and(|status| {
                matches!(status, ICalendarValue::Status(ICalendarStatus::Cancelled))
            });
        let mut components = vec![ICalendarComponent {
            component_type: itip_component.component_type.clone(),
            entries,
            component_ids: vec![],
        }];
        components.extend(
            alarm_source
                .filter(|_| !is_cancelled)
                .into_iter()
                .flat_map(|source| &source.component_ids)
                .filter_map(|id| ical.component_by_id(*id))
                .filter(|alarm| alarm.is_repeated_alarm())
                .take(MAX_USER_ALERTS)
                .map(ICalendarComponent::to_repeated_alarm),
        );
        let alarm_ids = (1u32..).take(components.len() - 1).collect();
        if let Some(instance) = components.first_mut() {
            instance.component_ids = alarm_ids;
        }
        self.copy(components)
    }
}

impl<'x> ItipSnapshots<'x> {
    pub(super) fn alarm_source(&self, instance_id: &InstanceId) -> Option<&'x ICalendarComponent> {
        match instance_id {
            InstanceId::Recurrence(recurrence_id) => self
                .occurrence_source(recurrence_id)
                .map(|source| source.comp),
            InstanceId::Main => None,
        }
    }
}

impl ItipSnapshot<'_> {
    pub(super) fn cancelled(&self) -> ICalendarComponent {
        ICalendarComponent {
            component_type: self.comp.component_type.clone(),
            entries: self
                .comp
                .entries
                .iter()
                .filter(|entry| {
                    !matches!(
                        entry.name,
                        ICalendarProperty::Status | ICalendarProperty::Other(_)
                    )
                })
                .cloned()
                .chain([ICalendarEntry {
                    name: ICalendarProperty::Status,
                    params: vec![],
                    values: [ICalendarValue::Status(ICalendarStatus::Cancelled)].into(),
                }])
                .collect(),
            component_ids: vec![],
        }
    }

    pub(super) fn cancelled_occurrence(
        &self,
        source: &ItipSnapshot<'_>,
        series: &Series<'_>,
        recurrence_id: &RecurrenceId,
    ) -> Option<Vec<ICalendarComponent>> {
        if !series.has_occurrence(recurrence_id.date) {
            return None;
        }
        let recurrence_entry = self.recurrence_entry(recurrence_id)?;
        let occurrence = ICalendarComponent {
            component_type: source.comp.component_type.clone(),
            entries: source
                .comp
                .entries
                .iter()
                .filter(|entry| {
                    !matches!(
                        entry.name,
                        ICalendarProperty::Status
                            | ICalendarProperty::Sequence
                            | ICalendarProperty::Dtstamp
                    )
                })
                .chain(self.comp.entries.iter().filter(|entry| {
                    matches!(
                        entry.name,
                        ICalendarProperty::Sequence | ICalendarProperty::Dtstamp
                    )
                }))
                .cloned()
                .chain([ICalendarEntry {
                    name: ICalendarProperty::Status,
                    params: vec![],
                    values: [ICalendarValue::Status(ICalendarStatus::Cancelled)].into(),
                }])
                .collect(),
            component_ids: Vec::new(),
        };
        series.occurrence(occurrence, recurrence_entry, recurrence_id.date)
    }
}

impl RepeatedAlarm for ICalendarComponent {
    fn is_repeated_alarm(&self) -> bool {
        self.component_type == ICalendarComponentType::VAlarm
            && self
                .property(&ICalendarProperty::Trigger)
                .and_then(|entry| entry.values.first())
                .is_some_and(|trigger| matches!(trigger, ICalendarValue::Duration(_)))
            && self.snoozed_alarms().next().is_none()
    }

    fn to_repeated_alarm(&self) -> Self {
        ICalendarComponent {
            component_type: ICalendarComponentType::VAlarm,
            entries: self
                .entries
                .iter()
                .filter(|entry| match &entry.name {
                    ICalendarProperty::Uid
                    | ICalendarProperty::RelatedTo
                    | ICalendarProperty::Acknowledged => false,
                    ICalendarProperty::Other(name) => !name.eq_ignore_ascii_case(APPLE_ALARM_UID),
                    _ => true,
                })
                .cloned()
                .collect(),
            component_ids: vec![],
        }
    }
}
