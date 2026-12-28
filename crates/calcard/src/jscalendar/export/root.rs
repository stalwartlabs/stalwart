/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::timezone::Tz,
    icalendar::ICalendarComponentType,
    jscalendar::{
        JSCalendarId, JSCalendarPrivacy, JSCalendarProperty, JSCalendarValue,
        export::{ConvertedComponent, State, participants::OrganizerExport},
        ext::{JSCalendarKeyExt, JSCalendarObjectExt},
    },
};
use jiff::civil;
use jmap_tools::{Key, Map, Value};
use std::{borrow::Cow, str::FromStr};

pub(super) struct RootMembers<'x, I: JSCalendarId, B: JSCalendarId> {
    pub(super) conversions: Option<ConvertedComponent<'x, I, B>>,
    pub(super) component_type: Option<ICalendarComponentType>,
    pub(super) uid: Option<Cow<'x, str>>,
    pub(super) locale: Option<Cow<'x, str>>,
    pub(super) organizer: OrganizerExport<'x>,
    pub(super) privacy: Option<JSCalendarPrivacy>,
    pub(super) has_unknown_privacy: bool,
    pub(super) main_location_id: Option<Cow<'x, str>>,
    pub(super) description_content_type: Option<Cow<'x, str>>,
    pub(super) start: Option<civil::DateTime>,
    pub(super) overrides: Option<Map<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>>,
    pub(super) has_only_dates: bool,
    pub(super) has_method: bool,
}

impl<'x, I: JSCalendarId, B: JSCalendarId> RootMembers<'x, I, B> {
    pub(super) fn take_from(state: &mut State<'x, I, B>) -> Self {
        let is_event_or_task = matches!(
            state.default_component_type,
            ICalendarComponentType::VEvent | ICalendarComponentType::VTodo
        );
        let mut root = Self {
            conversions: None,
            component_type: None,
            uid: state.uid.map(Cow::Borrowed),
            locale: None,
            organizer: OrganizerExport::default(),
            privacy: None,
            has_unknown_privacy: false,
            main_location_id: None,
            description_content_type: None,
            start: None,
            overrides: None,
            has_only_dates: false,
            has_method: false,
        };
        let mut is_show_without_time = false;
        let mut has_time_component = false;
        let mut has_time_zone = false;

        for (key, value) in state.entries.as_mut_vec() {
            let Key::Property(property) = key else {
                continue;
            };
            match (property, value) {
                (JSCalendarProperty::ICalendar, Value::Object(obj)) => {
                    root.conversions =
                        ConvertedComponent::try_from_object(std::mem::take(obj.as_mut_vec()));
                }
                (JSCalendarProperty::MainLocationId, Value::Str(text)) => {
                    root.main_location_id = Some(std::mem::take(text));
                }
                (JSCalendarProperty::TimeZone, Value::Str(text)) => {
                    state.tz = Tz::from_str(text.as_ref()).ok();
                    has_time_zone = true;
                }
                (JSCalendarProperty::EndTimeZone, Value::Str(text)) => {
                    state.tz_end = Tz::from_str(text.as_ref()).ok();
                }
                (JSCalendarProperty::RecurrenceIdTimeZone, Value::Str(text)) => {
                    state.tz_rid = Tz::from_str(text.as_ref()).ok();
                }
                (JSCalendarProperty::Uid, Value::Str(text)) => {
                    root.uid = Some(std::mem::take(text));
                }
                (JSCalendarProperty::Locale, Value::Str(text)) => {
                    root.locale = Some(std::mem::take(text));
                }
                (JSCalendarProperty::OrganizerCalendarAddress, Value::Str(text)) => {
                    root.organizer.address = Some(std::mem::take(text));
                }
                (JSCalendarProperty::SentBy, Value::Str(text)) => {
                    root.organizer.sent_by = Some(std::mem::take(text));
                }
                (JSCalendarProperty::Privacy, Value::Element(JSCalendarValue::Privacy(value))) => {
                    root.privacy = Some(*value);
                }
                (JSCalendarProperty::Privacy, Value::Str(_)) => {
                    root.privacy = Some(JSCalendarPrivacy::Private);
                    root.has_unknown_privacy = true;
                }
                (JSCalendarProperty::Method, value) if !value.is_null() => {
                    root.has_method = true;
                }
                (JSCalendarProperty::DescriptionContentType, Value::Str(text)) => {
                    root.description_content_type = Some(std::mem::take(text));
                }
                (JSCalendarProperty::Start, Value::Element(JSCalendarValue::DateTime(dt)))
                    if is_event_or_task =>
                {
                    has_time_component |= !dt.is_start_of_day();
                    root.start = dt.to_naive_date_time();
                }
                (
                    JSCalendarProperty::Due | JSCalendarProperty::RecurrenceId,
                    Value::Element(JSCalendarValue::DateTime(dt)),
                ) => {
                    has_time_component |= !dt.is_start_of_day();
                }
                (
                    JSCalendarProperty::Duration | JSCalendarProperty::EstimatedDuration,
                    Value::Element(JSCalendarValue::Duration(duration)),
                ) => {
                    has_time_component |=
                        duration.hours != 0 || duration.minutes != 0 || duration.seconds != 0;
                }
                (JSCalendarProperty::ShowWithoutTime, Value::Bool(value)) => {
                    is_show_without_time = *value;
                }
                (JSCalendarProperty::RecurrenceRule, Value::Object(obj)) => {
                    if let Some(Value::Element(JSCalendarValue::DateTime(dt))) =
                        obj.lookup(&Key::Property(JSCalendarProperty::Until))
                    {
                        has_time_component |= !dt.is_start_of_day();
                    }
                }
                (JSCalendarProperty::Type, Value::Element(JSCalendarValue::Type(typ))) => {
                    root.component_type = typ.to_icalendar_component_type();
                }
                (JSCalendarProperty::RecurrenceOverrides, Value::Object(obj))
                    if is_event_or_task =>
                {
                    has_time_component |= obj.iter().any(|(key, _)| {
                        matches!(key, Key::Property(JSCalendarProperty::DateTime(dt))
                            if !dt.is_start_of_day())
                    });
                    root.overrides = Some(std::mem::take(obj));
                }
                _ => (),
            }
        }

        root.has_only_dates = is_show_without_time && !has_time_component && !has_time_zone;
        root.remove_forbidden_overrides();
        root
    }

    fn remove_forbidden_overrides(&mut self) {
        let Some(overrides) = &mut self.overrides else {
            return;
        };
        for (_, value) in overrides.iter_mut() {
            let Value::Object(obj) = value else {
                continue;
            };

            obj.as_mut_vec().retain(|(key, value)| match key {
                Key::Property(JSCalendarProperty::Privacy) => {
                    let override_privacy = match value {
                        Value::Element(JSCalendarValue::Privacy(value)) => *value,
                        _ => JSCalendarPrivacy::Private,
                    };
                    if override_privacy > self.privacy.unwrap_or(JSCalendarPrivacy::Public) {
                        self.privacy = Some(override_privacy);
                        self.has_unknown_privacy = false;
                    }
                    false
                }
                key => !key.is_forbidden_override_key(),
            });
        }
    }
}

impl<I: JSCalendarId, B: JSCalendarId> ConvertedComponent<'_, I, B> {
    pub(super) fn remove_dates(&mut self) {
        self.converted_lookup.reset();
        self.converted_props.retain(|(keys, _)| {
            !matches!(
                keys.as_slice(),
                [Key::Property(
                    JSCalendarProperty::Start
                        | JSCalendarProperty::Due
                        | JSCalendarProperty::Duration
                )]
            )
        });
    }
}
