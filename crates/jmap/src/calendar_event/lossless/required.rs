/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::calendar_event::{EventMap, error::EventRejection};
use calcard::jscalendar::{JSCalendarProperty, JSCalendarType, JSCalendarValue};
use jmap_tools::{Key, Value};

#[derive(Debug, Default, Clone, Copy)]
pub(in crate::calendar_event) struct MissingProperties {
    start: bool,
    time_zone: bool,
}

pub(in crate::calendar_event) trait RequiredProperties {
    fn missing_properties(&self) -> MissingProperties;

    fn assert_required_properties(&self, before: MissingProperties) -> Result<(), EventRejection>;

    fn assert_main_location(&self) -> Result<(), EventRejection>;

    fn assert_dependent_properties(&self) -> Result<(), EventRejection>;
}

impl RequiredProperties for EventMap<'_> {
    fn missing_properties(&self) -> MissingProperties {
        let has = |property| {
            self.get(&Key::Property(property))
                .is_some_and(|value| !value.is_null())
        };
        let is_task = matches!(
            self.get(&Key::Property(JSCalendarProperty::Type)),
            Some(Value::Element(JSCalendarValue::Type(JSCalendarType::Task)))
        );
        MissingProperties {
            start: !is_task && !has(JSCalendarProperty::Start),
            time_zone: has(JSCalendarProperty::EndTimeZone) && !has(JSCalendarProperty::TimeZone),
        }
    }

    fn assert_required_properties(&self, before: MissingProperties) -> Result<(), EventRejection> {
        let missing = self.missing_properties();
        if missing.start && !before.start {
            Err(EventRejection::MissingStart)
        } else if missing.time_zone && !before.time_zone {
            Err(EventRejection::InvalidValue(
                JSCalendarProperty::EndTimeZone,
            ))
        } else {
            Ok(())
        }
    }

    fn assert_main_location(&self) -> Result<(), EventRejection> {
        let Some(Value::Str(location_id)) =
            self.get(&Key::Property(JSCalendarProperty::MainLocationId))
        else {
            return Ok(());
        };
        let has_name = self
            .get(&Key::Property(JSCalendarProperty::Locations))
            .and_then(|locations| locations.as_object_and_get(&Key::Borrowed(location_id)))
            .and_then(|location| {
                location.as_object_and_get(&Key::Property(JSCalendarProperty::Name))
            })
            .is_some_and(|name| matches!(name, Value::Str(_)));
        if has_name {
            Ok(())
        } else {
            Err(EventRejection::InvalidValue(
                JSCalendarProperty::MainLocationId,
            ))
        }
    }

    fn assert_dependent_properties(&self) -> Result<(), EventRejection> {
        let has = |property| {
            self.get(&Key::Property(property))
                .is_some_and(|value| !value.is_null())
        };
        for (property, required) in [
            (
                JSCalendarProperty::SentBy,
                JSCalendarProperty::OrganizerCalendarAddress,
            ),
            (
                JSCalendarProperty::RecurrenceIdTimeZone,
                JSCalendarProperty::RecurrenceId,
            ),
        ] {
            if has(property.clone()) && !has(required) {
                return Err(EventRejection::InvalidValue(property));
            }
        }
        Ok(())
    }
}
