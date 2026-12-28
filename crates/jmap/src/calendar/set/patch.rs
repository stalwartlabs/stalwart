/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::CalendarChanges;
use crate::{api::acl::JmapRights, calendar::alert::DefaultAlertObject};
use common::auth::AccessToken;
use groupware::calendar::{
    ALERT_WITH_TIME, CALENDAR_AVAILABILITY_ALL, CALENDAR_AVAILABILITY_ATTENDING,
    CALENDAR_AVAILABILITY_NONE, CALENDAR_INVISIBLE, CALENDAR_SUBSCRIBED, Calendar, DefaultAlert,
    MAX_SORT_ORDER, MAX_USER_ALERTS, Timezone, color::CssColor,
};
use jmap_proto::{
    error::set::SetError,
    object::{
        IdValue,
        calendar::{self, CalendarProperty, CalendarValue, IncludeInAvailability},
    },
};
use jmap_tools::{JsonPointerItem, Key, Value};
use types::{collection::Collection, id::Id};

pub(super) trait CalendarPatch {
    fn apply_patch(
        &mut self,
        expected_id: Option<Id>,
        updates: Value<'_, CalendarProperty, CalendarValue>,
        access_token: &AccessToken,
        account_id: u32,
    ) -> Result<CalendarChanges, SetError<CalendarProperty>>;
}

impl CalendarPatch for Calendar {
    fn apply_patch(
        &mut self,
        expected_id: Option<Id>,
        updates: Value<'_, CalendarProperty, CalendarValue>,
        access_token: &AccessToken,
        account_id: u32,
    ) -> Result<CalendarChanges, SetError<CalendarProperty>> {
        let personal_id = access_token.personal_id(account_id, Collection::Calendar);
        if access_token.is_member(account_id) {
            self.subscribe_member(personal_id);
        }
        let mut changes = CalendarChanges::default();

        for (property, value) in updates.into_expanded_object() {
            let Key::Property(property) = property else {
                return Err(SetError::invalid_properties()
                    .with_property(property.to_owned())
                    .with_description("Invalid property."));
            };

            if !matches!(
                property,
                CalendarProperty::Id
                    | CalendarProperty::Name
                    | CalendarProperty::Color
                    | CalendarProperty::SortOrder
                    | CalendarProperty::IsSubscribed
                    | CalendarProperty::IsVisible
                    | CalendarProperty::TimeZone
                    | CalendarProperty::IncludeInAvailability
                    | CalendarProperty::DefaultAlertsWithTime
                    | CalendarProperty::DefaultAlertsWithoutTime
                    | CalendarProperty::ShareWith
                    | CalendarProperty::Pointer(_)
            ) {
                changes.shared_properties = true;
            }

            match (property, value) {
                (CalendarProperty::Name, Value::Str(value)) if (1..=255).contains(&value.len()) => {
                    self.preferences_mut(personal_id).name = value.into_owned();
                }
                (CalendarProperty::Description, Value::Str(value)) if value.len() < 255 => {
                    self.preferences_mut(personal_id).description = value.into_owned().into();
                }
                (CalendarProperty::Description, Value::Null) => {
                    self.preferences_mut(personal_id).description = None;
                }
                (CalendarProperty::Color, Value::Str(value))
                    if CssColor::parse(&value).is_some_and(|color| color.is_standard()) =>
                {
                    self.preferences_mut(personal_id).color = value.into_owned().into();
                }
                (CalendarProperty::Color, Value::Null) => {
                    self.preferences_mut(personal_id).color = None;
                }
                (CalendarProperty::TimeZone, Value::Element(CalendarValue::Timezone(tz))) => {
                    self.preferences_mut(personal_id).time_zone = Timezone::IANA(tz.as_id());
                }
                (CalendarProperty::TimeZone, Value::Null) => {
                    self.preferences_mut(personal_id).time_zone = Timezone::Default;
                }
                (CalendarProperty::SortOrder, Value::Number(value))
                    if value.is_u64() && value.cast_to_u64() < u64::from(MAX_SORT_ORDER) =>
                {
                    self.preferences_mut(personal_id).sort_order = value.cast_to_u64() as u32;
                }
                (CalendarProperty::IsSubscribed, Value::Bool(subscribe)) => {
                    if subscribe {
                        self.preferences_mut(personal_id).flags |= CALENDAR_SUBSCRIBED;
                    } else {
                        self.preferences_mut(personal_id).flags &= !CALENDAR_SUBSCRIBED;
                    }
                }
                (CalendarProperty::IsVisible, Value::Bool(visible)) => {
                    if visible {
                        self.preferences_mut(personal_id).flags &= !CALENDAR_INVISIBLE;
                    } else {
                        self.preferences_mut(personal_id).flags |= CALENDAR_INVISIBLE;
                    }
                }
                (
                    CalendarProperty::IncludeInAvailability,
                    Value::Element(CalendarValue::IncludeInAvailability(availability)),
                ) => {
                    let flags = &mut self.preferences_mut(personal_id).flags;

                    match availability {
                        IncludeInAvailability::All => {
                            *flags &=
                                !(CALENDAR_AVAILABILITY_NONE | CALENDAR_AVAILABILITY_ATTENDING);
                            *flags |= CALENDAR_AVAILABILITY_ALL;
                        }
                        IncludeInAvailability::Attending => {
                            *flags &= !(CALENDAR_AVAILABILITY_NONE | CALENDAR_AVAILABILITY_ALL);
                            *flags |= CALENDAR_AVAILABILITY_ATTENDING;
                        }
                        IncludeInAvailability::None => {
                            *flags &=
                                !(CALENDAR_AVAILABILITY_ATTENDING | CALENDAR_AVAILABILITY_ALL);
                            *flags |= CALENDAR_AVAILABILITY_NONE;
                        }
                    }
                }
                (
                    property @ (CalendarProperty::DefaultAlertsWithTime
                    | CalendarProperty::DefaultAlertsWithoutTime),
                    value @ (Value::Object(_) | Value::Null),
                ) => {
                    let with_time = matches!(property, CalendarProperty::DefaultAlertsWithTime);
                    let alerts = &mut self.preferences_mut(personal_id).default_alerts;
                    changes.default_alerts = true;

                    alerts.retain(|alert| (alert.flags & ALERT_WITH_TIME != 0) != with_time);

                    if let Value::Object(value) = value {
                        for (key, value) in value.into_vec() {
                            if let Value::Object(value) = value {
                                alerts.push(DefaultAlert::from_object(
                                    key.to_string().into_owned(),
                                    value,
                                    with_time,
                                )?);
                            }
                        }
                    }
                }
                (CalendarProperty::ShareWith, value) => {
                    self.acls = JmapRights::acl_set::<calendar::Calendar>(value)?;
                    changes.acls = true;
                }
                (CalendarProperty::Pointer(pointer), value) => {
                    let mut ptr_iter = pointer.iter();

                    match ptr_iter.next() {
                        Some(JsonPointerItem::Key(Key::Property(CalendarProperty::ShareWith))) => {
                            self.acls = JmapRights::acl_patch::<calendar::Calendar>(
                                std::mem::take(&mut self.acls),
                                ptr_iter,
                                value,
                            )?;
                            changes.acls = true;
                        }
                        Some(JsonPointerItem::Key(Key::Property(
                            property @ (CalendarProperty::DefaultAlertsWithTime
                            | CalendarProperty::DefaultAlertsWithoutTime),
                        ))) => {
                            let id = match (ptr_iter.next(), ptr_iter.next()) {
                                (Some(JsonPointerItem::Key(key)), None) => {
                                    key.to_string().into_owned()
                                }
                                (Some(JsonPointerItem::Number(n)), None) => n.to_string(),
                                _ => {
                                    return Err(SetError::invalid_patch()
                                        .with_property(CalendarProperty::Pointer(pointer))
                                        .with_description("Field could not be patched."));
                                }
                            };
                            let with_time =
                                matches!(property, CalendarProperty::DefaultAlertsWithTime);
                            let alerts = &mut self.preferences_mut(personal_id).default_alerts;
                            changes.default_alerts = true;
                            alerts.retain(|alert| {
                                (alert.flags & ALERT_WITH_TIME != 0) != with_time || alert.id != id
                            });

                            if let Value::Object(value) = value {
                                alerts.push(DefaultAlert::from_object(id, value, with_time)?);
                            }
                        }
                        _ => {
                            return Err(SetError::invalid_patch()
                                .with_property(CalendarProperty::Pointer(pointer))
                                .with_description("Field could not be patched."));
                        }
                    }
                }
                (CalendarProperty::Id, value) => {
                    if !expected_id.is_some_and(|expected| value.is_id(expected)) {
                        return Err(SetError::invalid_properties()
                            .with_property(CalendarProperty::Id)
                            .with_description("The id property is immutable."));
                    }
                }
                (property, _) => {
                    return Err(SetError::invalid_properties()
                        .with_property(property)
                        .with_description("Field could not be set."));
                }
            }
        }

        let preferences = self.preferences(personal_id);
        if preferences.name.is_empty() {
            return Err(SetError::invalid_properties()
                .with_property(CalendarProperty::Name)
                .with_description("Missing name."));
        }

        if changes.default_alerts {
            let with_time = preferences
                .default_alerts
                .iter()
                .filter(|alert| alert.flags & ALERT_WITH_TIME != 0)
                .count();
            for (property, count) in [
                (CalendarProperty::DefaultAlertsWithTime, with_time),
                (
                    CalendarProperty::DefaultAlertsWithoutTime,
                    preferences.default_alerts.len() - with_time,
                ),
            ] {
                if count > MAX_USER_ALERTS {
                    return Err(SetError::invalid_properties()
                    .with_property(property)
                    .with_description(format!(
                        "A calendar cannot have more than {MAX_USER_ALERTS} default alerts of each kind."
                    )));
                }
            }
        }

        Ok(changes)
    }
}
