/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        PartialDateTime,
        timezone::{Tz, ZonedDateTime},
    },
    icalendar::{
        ICalendarComponentType, ICalendarDuration, ICalendarEntry, ICalendarParameterName,
        ICalendarProperty, ICalendarValue, timezone::TzResolver,
    },
    jscalendar::{
        JSCalendarDateTime, JSCalendarId, JSCalendarProperty, JSCalendarValue,
        import::{EntryState, ICalendarConvertedProperty, ICalendarParams, RemainingValues, State},
    },
};
use jmap_tools::Value;

impl JSCalendarDateTime {
    pub(super) fn utc(value: &PartialDateTime) -> Self {
        JSCalendarDateTime::new(value.to_timestamp().unwrap_or_default(), false)
    }

    pub(super) fn local(dt: ZonedDateTime) -> Self {
        JSCalendarDateTime::new(dt.naive_timestamp(), true)
    }

    pub(super) fn local_in(dt: ZonedDateTime, tz: Option<Tz>) -> Self {
        JSCalendarDateTime::local(
            if dt.timezone().is_floating() || tz == Some(dt.timezone()) {
                dt
            } else {
                dt.with_timezone(tz.unwrap_or_default())
            },
        )
    }
}

impl ICalendarEntry {
    pub(super) fn is_end_of(&self, component_type: &ICalendarComponentType) -> bool {
        match (&self.name, self.values.first()) {
            (ICalendarProperty::Dtend, Some(ICalendarValue::PartialDateTime(value))) => {
                value.has_date()
            }
            (ICalendarProperty::Due, Some(ICalendarValue::PartialDateTime(value))) => {
                component_type == &ICalendarComponentType::VTodo && value.has_date()
            }
            (ICalendarProperty::Duration, Some(ICalendarValue::Duration(_))) => true,
            _ => false,
        }
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn convert_utc(
        &mut self,
        entry: &mut EntryState,
        property: JSCalendarProperty<I>,
        value: &PartialDateTime,
    ) {
        self.convert_date(entry, property, JSCalendarDateTime::utc(value));
    }

    fn convert_date(
        &mut self,
        entry: &mut EntryState,
        property: JSCalendarProperty<I>,
        dt: JSCalendarDateTime,
    ) {
        self.convert(
            entry,
            property,
            Value::Element(JSCalendarValue::DateTime(dt)),
        );
    }

    pub(super) fn convert_duration(
        &mut self,
        entry: &mut EntryState,
        property: JSCalendarProperty<I>,
        duration: ICalendarDuration,
    ) {
        self.convert(
            entry,
            property,
            Value::Element(JSCalendarValue::Duration(duration)),
        );
    }

    pub(super) fn adopt_time_zone(&mut self, tz: Tz) {
        if self.tz_start.is_none() && !self.start_is_date {
            self.tz_start = tz.to_resolved();
        }
    }

    fn show_date_without_time(&mut self, value: &PartialDateTime) {
        if !value.has_time() {
            self.entries
                .insert(JSCalendarProperty::ShowWithoutTime, Value::Bool(true));
        }
    }

    pub(super) fn import_start(
        &mut self,
        entry: &mut EntryState,
        value: PartialDateTime,
        rest: RemainingValues,
        tz_resolver: &TzResolver<String>,
    ) {
        self.tz_start = entry.take_date_tz(&value, tz_resolver);
        let Some(dt) = value.to_date_time_with_tz(self.tz_start.unwrap_or_default()) else {
            self.tz_start = None;
            entry.keep_values(ICalendarValue::PartialDateTime(value), rest);
            return;
        };

        self.has_dates = true;
        self.start = Some(dt);
        self.start_is_date = !value.has_time();
        entry.remove_tz_id(self.tz_start);
        self.convert_date(
            entry,
            JSCalendarProperty::Start,
            JSCalendarDateTime::local(dt),
        );
        self.show_date_without_time(&value);
        self.adopt_time_zone(dt.timezone());
    }

    pub(super) fn import_end(
        &mut self,
        entry: &mut EntryState,
        value: PartialDateTime,
        rest: RemainingValues,
        tz_resolver: &TzResolver<String>,
    ) {
        let tz = entry.take_date_tz(&value, tz_resolver);
        self.tz_end = tz.or(self.tz_start);
        let span = self
            .start
            .or(self.recurrence_id)
            .and_then(|start| match self.tz_end {
                Some(tz) if self.tz_start.is_none() => tz.from_local(start.naive_local()),
                _ => Some(start),
            })
            .zip(value.to_date_time_with_tz(self.tz_end.unwrap_or_default()))
            .filter(|(start, end)| end > start);
        let Some((start, end)) = span else {
            self.tz_end = None;
            entry.keep_values(ICalendarValue::PartialDateTime(value), rest);
            return;
        };
        if tz.is_none()
            && end.timezone().is_utc()
            && self.tz_start.is_some_and(|tz| !tz.is_utc())
            && !entry.entry.has_parameter(&ICalendarParameterName::Tzid)
        {
            self.tz_end = end.timezone().to_resolved();
        }

        let days = if value.has_time() {
            0
        } else {
            i64::from(end.days_since(start))
        };
        let duration = if days > 0 {
            ICalendarDuration::from_days(days)
        } else {
            ICalendarDuration::between(start, end)
        };

        self.has_dates = true;
        self.ends_by_date = true;
        self.tz_end = self.tz_end.or_else(|| end.timezone().to_resolved());
        if let Some(tz) = self.tz_end {
            self.adopt_time_zone(tz);
        }
        if self.tz_start.is_some() {
            entry.remove_tz_id(self.tz_end);
        }
        entry.set_map_name();
        self.convert_duration(entry, JSCalendarProperty::Duration, duration);
        self.show_date_without_time(&value);
    }

    pub(super) fn import_due(
        &mut self,
        entry: &mut EntryState,
        value: PartialDateTime,
        rest: RemainingValues,
        tz_resolver: &TzResolver<String>,
    ) {
        let tz = entry.take_date_tz(&value, tz_resolver).or(self.tz_start);
        let Some(dt) = value.to_date_time_with_tz(tz.unwrap_or_default()) else {
            entry.keep_values(ICalendarValue::PartialDateTime(value), rest);
            return;
        };

        self.has_dates = true;
        self.adopt_time_zone(dt.timezone());
        if tz == self.tz_start {
            entry.remove_tz_id(tz);
        }
        self.due = value.has_time().then_some(dt);
        self.convert_date(
            entry,
            JSCalendarProperty::Due,
            JSCalendarDateTime::local(dt.with_timezone(self.tz_start.unwrap_or_default())),
        );
        self.show_date_without_time(&value);
    }

    pub(super) fn import_recurrence_id(
        &mut self,
        entry: &mut EntryState,
        value: PartialDateTime,
        rest: RemainingValues,
        tz_resolver: &TzResolver<String>,
    ) {
        let tz = entry.take_date_tz(&value, tz_resolver);
        let Some(dt) = value.to_date_time_with_tz(tz.unwrap_or_default()) else {
            entry.keep_values(ICalendarValue::PartialDateTime(value), rest);
            return;
        };

        self.has_dates = true;
        self.recurrence_id = Some(dt);
        self.recurrence_id_is_date = !value.has_time();
        if self.start.is_none() {
            self.show_date_without_time(&value);
        }

        entry.remove_tz_id(tz);
        if self.recurrence_id_is_date {
            entry.remove_param(&ICalendarParameterName::Value);
        }
        entry.set_converted_to_property(&JSCalendarProperty::<I>::RecurrenceId);
    }

    pub(super) fn has_start_or_due(&self) -> bool {
        self.entries.contains(JSCalendarProperty::Start)
            || self.entries.contains(JSCalendarProperty::Due)
    }

    pub(super) fn is_dateless_task(&self) -> bool {
        self.component_type == ICalendarComponentType::VTodo
            && self.recurrence_id.is_none()
            && !self.has_start_or_due()
    }

    pub(super) fn default_to_one_day(&mut self) {
        if self.has_end || self.component_type != ICalendarComponentType::VEvent {
            return;
        }
        self.entries.insert(
            JSCalendarProperty::Duration,
            Value::Element(JSCalendarValue::Duration(ICalendarDuration::from_days(1))),
        );
        if self.include_ical_components {
            self.ical_converted_properties.insert(
                JSCalendarProperty::Duration::<I>.to_string().into_owned(),
                ICalendarConvertedProperty {
                    name: ICalendarProperty::Dtstart,
                    value_type: None,
                    params: ICalendarParams::default(),
                },
            );
        }
    }

    pub(super) fn default_to_recurrence_time_zone(&mut self) {
        if self.tz_start.is_none() && !self.has_start_or_due() {
            self.tz_start = self
                .recurrence_id
                .and_then(|recurrence_id| recurrence_id.timezone().to_resolved());
        }
    }
}
