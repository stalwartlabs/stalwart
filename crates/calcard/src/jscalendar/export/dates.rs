/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        export::OutputBudget,
        timezone::{NominalDuration, Tz, ZonedDateTime},
    },
    icalendar::{
        ICalendarComponent, ICalendarComponentType, ICalendarDuration, ICalendarEntry,
        ICalendarParameterName, ICalendarParameterValue, ICalendarProperty, ICalendarValue,
        ICalendarValueType,
    },
    jscalendar::{JSCalendarId, JSCalendarProperty, JSCalendarValue, export::ConvertedComponent},
};
use jmap_tools::Value;

#[derive(Debug, Clone, Copy)]
pub(super) struct EventSpan {
    pub(super) start: Option<ZonedDateTime>,
    pub(super) tz_end: Option<Tz>,
    pub(super) is_date: bool,
}

impl EventSpan {
    fn end(&self, duration: &ICalendarDuration) -> Option<ZonedDateTime> {
        let end = self.start?.checked_add_nominal(duration.to_nominal()?)?;
        Some(
            self.tz_end
                .map(|tz_end| end.with_timezone(tz_end))
                .unwrap_or(end),
        )
    }
}

impl ICalendarComponent {
    pub(super) fn import_duration<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        duration: ICalendarDuration,
        span: EventSpan,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) {
        let end_property = if span.tz_end.is_none() {
            ICalendarProperty::Duration
        } else {
            ICalendarProperty::Dtend
        };
        let mut entry = ICalendarEntry::new(end_property.clone()).import_converted(
            &[JSCalendarProperty::Duration],
            conversions,
            output,
        );
        if entry.name == ICalendarProperty::Dtstart {
            if self.component_type == ICalendarComponentType::VEvent
                && span.is_date
                && span.start.is_some()
                && duration.to_nominal() == Some(NominalDuration::DAY)
            {
                return;
            }
            entry = ICalendarEntry::new(end_property);
        }
        if entry.name == ICalendarProperty::Dtend
            && span.start.is_some()
            && !span.is_date
            && duration.as_seconds() == 0
        {
            return;
        }
        if entry.name != ICalendarProperty::Dtend {
            self.entries.push(entry.with_value(duration));
        } else if let Some(end) = span.end(&duration) {
            self.entries.push(entry.with_date(end, span.is_date));
        } else {
            self.insert_jsprop::<I, B>(
                output,
                &[JSCalendarProperty::Duration::<I>.to_string().as_ref()],
                Value::Element(JSCalendarValue::Duration(duration)),
            );
        }
    }

    pub(super) fn keep_end_time_zone<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        tz: Option<Tz>,
        tz_end: Option<Tz>,
        output: &mut OutputBudget,
    ) {
        if tz.is_some()
            && tz != tz_end
            && let Some(name) = tz_end.and_then(|tz_end| tz_end.name())
            && !self.has_property(&ICalendarProperty::Dtend)
        {
            self.insert_jsprop::<I, B>(
                output,
                &[JSCalendarProperty::EndTimeZone::<I>.to_string().as_ref()],
                Value::Str(name),
            );
        }
    }

    pub(super) fn import_show_without_time<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        show_without_time: ICalendarEntry,
        output: &mut OutputBudget,
    ) {
        if !matches!(
            show_without_time.values.first(),
            Some(ICalendarValue::Boolean(true))
        ) {
            return;
        }
        let mut has_date = false;
        let mut has_date_time = false;
        for entry in self.entries.iter().filter(|entry| {
            matches!(
                entry.name,
                ICalendarProperty::Dtstart | ICalendarProperty::Due
            )
        }) {
            if matches!(
                entry.parameter(&ICalendarParameterName::Value),
                Some(ICalendarParameterValue::Value(ICalendarValueType::Date))
            ) {
                has_date = true;
            } else {
                has_date_time = true;
            }
        }
        if has_date_time {
            self.entries
                .push(show_without_time.with_value_type(ICalendarValueType::Boolean));
        } else if !has_date {
            self.insert_jsprop::<I, B>(
                output,
                &[JSCalendarProperty::ShowWithoutTime::<I>
                    .to_string()
                    .as_ref()],
                Value::Bool(true),
            );
        }
    }
}
