/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */
use calcard::{
    icalendar::ICalendarDuration,
    jscalendar::{JSCalendarAlertAction, JSCalendarRelativeTo, JSCalendarType},
};
use groupware::calendar::{
    ALERT_EMAIL, ALERT_RELATIVE_TO_END, ALERT_WITH_TIME, ArchivedDefaultAlert, DefaultAlert,
};
use jmap_proto::{
    error::set::SetError,
    object::calendar::{CalendarProperty, CalendarValue},
};
use jmap_tools::{Key, Map, Value};

pub(super) trait DefaultAlertView {
    fn id(&self) -> &str;

    fn offset(&self) -> ICalendarDuration;

    fn flags(&self) -> u16;

    fn to_entry(
        &self,
    ) -> (
        Key<'static, CalendarProperty>,
        Value<'static, CalendarProperty, CalendarValue>,
    ) {
        let flags = self.flags();
        (
            Key::Owned(self.id().to_string()),
            Value::Object(Map::from(vec![
                (
                    Key::Property(CalendarProperty::Type),
                    Value::Element(CalendarValue::Type(JSCalendarType::Alert)),
                ),
                (
                    Key::Property(CalendarProperty::Action),
                    Value::Element(CalendarValue::Action(if flags & ALERT_EMAIL != 0 {
                        JSCalendarAlertAction::Email
                    } else {
                        JSCalendarAlertAction::Display
                    })),
                ),
                (
                    Key::Property(CalendarProperty::Trigger),
                    Value::Object(Map::from(vec![
                        (
                            Key::Property(CalendarProperty::Type),
                            Value::Element(CalendarValue::Type(JSCalendarType::OffsetTrigger)),
                        ),
                        (
                            Key::Property(CalendarProperty::Offset),
                            Value::Element(CalendarValue::Duration(self.offset())),
                        ),
                        (
                            Key::Property(CalendarProperty::RelativeTo),
                            Value::Element(CalendarValue::RelativeTo(
                                if flags & ALERT_RELATIVE_TO_END != 0 {
                                    JSCalendarRelativeTo::End
                                } else {
                                    JSCalendarRelativeTo::Start
                                },
                            )),
                        ),
                    ])),
                ),
            ])),
        )
    }
}

impl DefaultAlertView for DefaultAlert {
    fn id(&self) -> &str {
        &self.id
    }

    fn offset(&self) -> ICalendarDuration {
        self.offset.clone()
    }

    fn flags(&self) -> u16 {
        self.flags
    }
}

impl DefaultAlertView for ArchivedDefaultAlert {
    fn id(&self) -> &str {
        self.id.as_str()
    }

    fn offset(&self) -> ICalendarDuration {
        self.offset.to_native()
    }

    fn flags(&self) -> u16 {
        self.flags.to_native()
    }
}

pub(super) trait DefaultAlertObject: Sized {
    fn from_object(
        id: String,
        value: Map<'_, CalendarProperty, CalendarValue>,
        with_time: bool,
    ) -> Result<Self, SetError<CalendarProperty>>;
}

impl DefaultAlertObject for DefaultAlert {
    fn from_object(
        id: String,
        value: Map<'_, CalendarProperty, CalendarValue>,
        with_time: bool,
    ) -> Result<Self, SetError<CalendarProperty>> {
        let mut alert = DefaultAlert {
            id,
            ..Default::default()
        };
        let mut has_offset = false;
        let invalid = |description: &'static str| {
            SetError::invalid_properties()
                .with_property(if with_time {
                    CalendarProperty::DefaultAlertsWithTime
                } else {
                    CalendarProperty::DefaultAlertsWithoutTime
                })
                .with_description(description)
        };

        for (key, value) in value.into_vec() {
            let Key::Property(key) = key else {
                continue;
            };

            match (key, value) {
                (CalendarProperty::Type, Value::Element(CalendarValue::Type(value)))
                    if value != JSCalendarType::Alert =>
                {
                    return Err(invalid("Invalid alert object type."));
                }
                (
                    CalendarProperty::Action,
                    Value::Element(CalendarValue::Action(JSCalendarAlertAction::Email)),
                ) => {
                    alert.flags |= ALERT_EMAIL;
                }
                (CalendarProperty::Trigger, Value::Object(value)) => {
                    for (key, value) in value.into_vec() {
                        let Key::Property(key) = key else {
                            continue;
                        };

                        match (key, value) {
                            (
                                CalendarProperty::RelativeTo,
                                Value::Element(CalendarValue::RelativeTo(
                                    JSCalendarRelativeTo::End,
                                )),
                            ) => {
                                alert.flags |= ALERT_RELATIVE_TO_END;
                            }
                            (
                                CalendarProperty::Offset,
                                Value::Element(CalendarValue::Duration(value)),
                            ) => {
                                alert.offset = value;
                                has_offset = true;
                            }
                            (
                                CalendarProperty::Type,
                                Value::Element(CalendarValue::Type(value)),
                            ) if value != JSCalendarType::OffsetTrigger => {
                                return Err(invalid("Default alerts must use an OffsetTrigger."));
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }

        if has_offset {
            if with_time {
                alert.flags |= ALERT_WITH_TIME;
            }

            Ok(alert)
        } else {
            Err(invalid("Missing alert offset."))
        }
    }
}
