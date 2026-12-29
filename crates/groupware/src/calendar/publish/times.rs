/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::zones::ZoneName;
use calcard::icalendar::{
    ArchivedICalendarEntry, ArchivedICalendarParameterName, ArchivedICalendarParameterValue,
    ArchivedICalendarValue, ArchivedICalendarValueType, ICalendarEntry, ICalendarParameter,
    ICalendarParameterName, ICalendarParameterValue, ICalendarProperty, ICalendarValue,
    ICalendarValueType,
};
use std::mem;
use store::write::serialize::rkyv_deserialize;
use trc::AddContext;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TimeUse {
    Original,
    ExceptionDate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Written {
    Yes,
    No,
}

pub(super) trait PublishedTimes {
    fn write_times(
        &self,
        zone: ZoneName<'_>,
        time_use: TimeUse,
        out: &mut String,
    ) -> trc::Result<Written>;

    fn is_time_only(&self) -> bool;
}

impl PublishedTimes for ArchivedICalendarEntry {
    fn write_times(
        &self,
        zone: ZoneName<'_>,
        time_use: TimeUse,
        out: &mut String,
    ) -> trc::Result<Written> {
        if self.values.is_empty() {
            return Ok(Written::No);
        }
        if zone == ZoneName::Original && time_use == TimeUse::Original && self.is_time_only() {
            let _ = self.write_to(out);
            return Ok(Written::Yes);
        }

        let mut entry = rkyv_deserialize::<_, ICalendarEntry>(self).caused_by(trc::location!())?;
        entry.values.retain(|value| {
            matches!(
                value,
                ICalendarValue::PartialDateTime(_)
                    | ICalendarValue::Period(_)
                    | ICalendarValue::Duration(_)
                    | ICalendarValue::RecurrenceRule(_)
            )
        });
        if entry.values.is_empty() {
            return Ok(Written::No);
        }
        let mut has_zone = false;
        entry
            .params
            .retain_mut(|param| match (&param.name, &param.value) {
                (ICalendarParameterName::Tzid, ICalendarParameterValue::Text(_)) if !has_zone => {
                    has_zone = true;
                    match zone {
                        ZoneName::Original => true,
                        ZoneName::Renamed(name) => {
                            *param = ICalendarParameter::tzid(name.to_string());
                            true
                        }
                        ZoneName::Floating => false,
                    }
                }
                (ICalendarParameterName::Value, ICalendarParameterValue::Value(value_type)) => {
                    matches!(
                        value_type,
                        ICalendarValueType::Date
                            | ICalendarValueType::DateTime
                            | ICalendarValueType::Period
                    )
                }
                (ICalendarParameterName::Range, ICalendarParameterValue::Bool(_)) => {
                    time_use == TimeUse::Original
                }
                _ => false,
            });
        if time_use == TimeUse::ExceptionDate {
            entry.name = ICalendarProperty::Exdate;
        }
        let _ = entry.write_to(out);
        Ok(Written::Yes)
    }

    fn is_time_only(&self) -> bool {
        let mut has_zone = false;
        self.params
            .iter()
            .all(|param| match (&param.name, &param.value) {
                (
                    ArchivedICalendarParameterName::Tzid,
                    ArchivedICalendarParameterValue::Text(_),
                ) => !mem::replace(&mut has_zone, true),
                (
                    ArchivedICalendarParameterName::Value,
                    ArchivedICalendarParameterValue::Value(value_type),
                ) => matches!(
                    value_type,
                    ArchivedICalendarValueType::Date
                        | ArchivedICalendarValueType::DateTime
                        | ArchivedICalendarValueType::Period
                ),
                (
                    ArchivedICalendarParameterName::Range,
                    ArchivedICalendarParameterValue::Bool(_),
                ) => true,
                _ => false,
            })
            && self.values.iter().all(|value| {
                matches!(
                    value,
                    ArchivedICalendarValue::PartialDateTime(_)
                        | ArchivedICalendarValue::Period(_)
                        | ArchivedICalendarValue::Duration(_)
                        | ArchivedICalendarValue::RecurrenceRule(_)
                )
            })
    }
}
