/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::acl::JmapRights,
    calendar::{Availability, alert::DefaultAlertView},
};
use groupware::calendar::{ALERT_WITH_TIME, CALENDAR_INVISIBLE, CALENDAR_SUBSCRIBED, Calendar};
use jmap_proto::object::calendar::{self, CalendarProperty, CalendarValue, IncludeInAvailability};
use jmap_tools::{Map, Value};

pub(super) type ServerSetProperties = Vec<(
    CalendarProperty,
    Value<'static, CalendarProperty, CalendarValue>,
)>;

pub(super) trait CalendarServerSet {
    fn server_set_values(
        &self,
        personal_id: u32,
        client_properties: &[CalendarProperty],
    ) -> ServerSetProperties;
}

impl CalendarServerSet for Calendar {
    fn server_set_values(
        &self,
        personal_id: u32,
        client_properties: &[CalendarProperty],
    ) -> ServerSetProperties {
        let preferences = self.preferences(personal_id);
        let default_alerts = |with_time: bool| {
            Value::Object(Map::from_iter(
                preferences
                    .default_alerts
                    .iter()
                    .filter(|alert| (alert.flags & ALERT_WITH_TIME != 0) == with_time)
                    .map(DefaultAlertView::to_entry),
            ))
        };
        [
            (
                CalendarProperty::SortOrder,
                Value::Number(preferences.sort_order.into()),
            ),
            (
                CalendarProperty::IsSubscribed,
                Value::Bool(preferences.flags & CALENDAR_SUBSCRIBED != 0),
            ),
            (
                CalendarProperty::IsVisible,
                Value::Bool(preferences.flags & CALENDAR_INVISIBLE == 0),
            ),
            (
                CalendarProperty::IncludeInAvailability,
                Value::Element(CalendarValue::IncludeInAvailability(
                    IncludeInAvailability::from_flags(preferences.flags)
                        .unwrap_or(IncludeInAvailability::All),
                )),
            ),
            (
                CalendarProperty::DefaultAlertsWithTime,
                default_alerts(true),
            ),
            (
                CalendarProperty::DefaultAlertsWithoutTime,
                default_alerts(false),
            ),
            (
                CalendarProperty::MyRights,
                JmapRights::all_rights::<calendar::Calendar>(),
            ),
            (CalendarProperty::Description, Value::Null),
            (CalendarProperty::Color, Value::Null),
            (CalendarProperty::TimeZone, Value::Null),
            (CalendarProperty::ShareWith, Value::Null),
        ]
        .into_iter()
        .filter(|(property, _)| !client_properties.contains(property))
        .collect()
    }
}
