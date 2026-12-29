/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    icalendar::{ICalendarParameter, ICalendarParameterName, ICalendarValue},
    jscalendar::{
        JSCalendarId, JSCalendarProperty, JSCalendarType, JSCalendarValue,
        ext::JSCalendarKeyExt,
        import::{EntryState, State, members::MemberId},
    },
};
use jmap_tools::{Key, Value};
use std::mem;

impl ICalendarValue {
    pub(super) fn geo_uri(latitude: f64, longitude: Option<ICalendarValue>) -> String {
        let longitude = longitude
            .and_then(|value| value.as_float())
            .unwrap_or_default();
        format!("geo:{latitude},{longitude}")
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn is_derived_from_component(&mut self, entry: &EntryState, name: &str) -> bool {
        if !self.has_locations || !entry.entry.is_derived() {
            return false;
        }
        if mem::replace(&mut self.has_derived_location, true) {
            return true;
        }
        let jsid = entry.entry.member_id(self.max_id_length);
        let location_id = self
            .entries
            .get(JSCalendarProperty::Locations)
            .and_then(Value::as_object)
            .and_then(|locations| {
                locations
                    .iter()
                    .filter(|(_, location)| {
                        location
                            .as_object_and_get(&Key::Property(JSCalendarProperty::Name))
                            .and_then(Value::as_str)
                            .is_some_and(|location_name| location_name == name)
                    })
                    .map(|(key, _)| key)
                    .min_by_key(|key| !jsid.is_some_and(|jsid| key.same_key(&Key::Borrowed(jsid))))
                    .map(|key| key.to_string().into_owned())
            });
        match location_id {
            Some(location_id) => {
                self.entries.insert(
                    JSCalendarProperty::MainLocationId,
                    Value::Str(location_id.into()),
                );
                true
            }
            None => jsid.is_none(),
        }
    }

    pub(super) fn import_location(&mut self, entry: &mut EntryState, name: String) {
        let (location_id, default_id) = match entry.entry.member_id(self.max_id_length) {
            Some(location_id) => (location_id.to_string(), None),
            None => {
                let location_id = name.default_member_id();
                (location_id.clone(), Some(location_id))
            }
        };

        if self.has_locations {
            self.entries.insert(
                JSCalendarProperty::MainLocationId,
                Value::Str(location_id.clone().into()),
            );
        }
        self.main_location_id = Some(location_id);

        self.map_named_entry(
            entry,
            &[
                ICalendarParameterName::Jsid,
                ICalendarParameterName::Derived,
            ],
            JSCalendarProperty::Locations,
            (JSCalendarProperty::Name, Value::Str(name.into())),
            [(
                Key::Property(JSCalendarProperty::Type),
                Value::Element(JSCalendarValue::Type(JSCalendarType::Location)),
            )],
            default_id,
        );
    }

    pub(super) fn import_coordinates(&mut self, entry: &mut EntryState, uri: String) {
        if entry.entry.member_id(self.max_id_length).is_none()
            && let Some(main_location_id) = self.main_location_id.take()
        {
            entry
                .entry
                .add_param(ICalendarParameter::jsid(main_location_id));
        }

        entry.set_map_name();
        self.map_named_entry(
            entry,
            &[
                ICalendarParameterName::Jsid,
                ICalendarParameterName::Derived,
            ],
            JSCalendarProperty::Locations,
            (JSCalendarProperty::Coordinates, Value::Str(uri.into())),
            [(
                Key::Property(JSCalendarProperty::Type),
                Value::Element(JSCalendarValue::Type(JSCalendarType::Location)),
            )],
            None,
        );
    }

    pub(super) fn import_conference(&mut self, entry: &mut EntryState, uri: String) {
        self.map_named_entry(
            entry,
            &[
                ICalendarParameterName::Jsid,
                ICalendarParameterName::Feature,
                ICalendarParameterName::Label,
            ],
            JSCalendarProperty::VirtualLocations,
            (JSCalendarProperty::Uri, Value::Str(uri.into())),
            [(
                Key::Property(JSCalendarProperty::Type),
                Value::Element(JSCalendarValue::Type(JSCalendarType::VirtualLocation)),
            )],
            None,
        );
    }
}
