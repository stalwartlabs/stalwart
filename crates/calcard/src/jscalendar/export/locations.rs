/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{IanaParse, jsprop::converted::ConvertedQuery},
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarParameter,
        ICalendarParameterName, ICalendarParameterValue, ICalendarProperty, ICalendarValue, Uri,
    },
    jscalendar::{
        JSCalendarId, JSCalendarProperty, JSCalendarValue,
        export::{ConvertedComponent, ExportContext, jsprop::JSPropSet},
        ext::{JSCalendarKeyExt, JSCalendarObjectExt},
    },
};
use jmap_tools::{Key, Map, Value};
use std::iter;
use uuid::Uuid;

const NAME_SEPARATOR: &str = ", ";

struct LocationExport<'x, I: JSCalendarId, B: JSCalendarId> {
    id: Key<'x, JSCalendarProperty<I>>,
    conversions: Option<ConvertedComponent<'x, I, B>>,
    component: Option<ICalendarComponent>,
    is_derived: bool,
    is_uuid5_key: bool,
    references_key: bool,
}

trait LocationObject {
    fn needs_component(&self) -> bool;
}

impl<I: JSCalendarId, B: JSCalendarId> LocationObject
    for Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>
{
    fn needs_component(&self) -> bool {
        let mut has_entry = false;
        for (key, value) in self.iter() {
            match (key, value) {
                (
                    Key::Property(
                        JSCalendarProperty::Links
                        | JSCalendarProperty::LocationTypes
                        | JSCalendarProperty::Description,
                    ),
                    value,
                ) if !value.is_null() => return true,
                (
                    Key::Property(JSCalendarProperty::Name | JSCalendarProperty::Coordinates),
                    Value::Str(_),
                ) => has_entry = true,
                _ => {}
            }
        }
        !has_entry
    }
}

trait LocationMap {
    fn has_location(&self, id: &str) -> bool;

    fn joined_names(&self) -> Option<String>;
}

impl<I: JSCalendarId, B: JSCalendarId> LocationMap
    for Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>
{
    fn has_location(&self, id: &str) -> bool {
        self.iter().any(|(key, _)| key.to_string() == id)
    }

    fn joined_names(&self) -> Option<String> {
        let mut names = self
            .iter()
            .filter_map(|(_, location)| {
                location
                    .as_object_and_get(&Key::Property(JSCalendarProperty::Name))
                    .and_then(Value::as_str)
            })
            .filter(|name| !name.trim().is_empty());
        let mut joined = names.next()?.into_owned();
        let second = names.next()?;
        for name in iter::once(second).chain(names) {
            joined.push_str(NAME_SEPARATOR);
            joined.push_str(&name);
        }
        Some(joined)
    }
}

impl<I: JSCalendarId, B: JSCalendarId> ConvertedComponent<'_, I, B> {
    fn has_geo(&mut self, location_id: &str) -> bool {
        let candidates = self.converted_lookup.candidates(
            &self.converted_props,
            None,
            &ConvertedQuery {
                language: None,
                path: &[
                    JSCalendarProperty::Locations,
                    JSCalendarProperty::Coordinates,
                ],
                id: Some(location_id),
                id_position: 1,
                excluded: None,
            },
        );
        self.converted_props
            .get(candidates)
            .unwrap_or_default()
            .iter()
            .any(|(keys, value)| {
                matches!(
                    keys.as_slice(),
                    [
                        Key::Property(JSCalendarProperty::Locations),
                        id,
                        Key::Property(JSCalendarProperty::Coordinates)
                    ] if id.same_key(&Key::Borrowed(location_id))
                ) && value
                    .as_object_and_get(&Key::Property(JSCalendarProperty::Name))
                    .and_then(Value::as_str)
                    .and_then(|name| ICalendarProperty::parse(name.as_bytes()))
                    == Some(ICalendarProperty::Geo)
            })
    }
}

impl ICalendar {
    pub(super) fn export_locations<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        parent: &mut ICalendarComponent,
        locations: Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        main_location_id: Option<&str>,
        uid: Option<&str>,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        options: &mut ExportContext<'_, B>,
    ) {
        let has_siblings = locations.len() > 1;
        if has_siblings
            && !main_location_id.is_some_and(|main_id| locations.has_location(main_id))
            && let Some(names) = locations.joined_names()
        {
            parent.entries.push(
                ICalendarEntry::new(ICalendarProperty::Location)
                    .with_param(ICalendarParameter::derived(true))
                    .with_value(names),
            );
        }
        for (id, value) in locations.into_vec() {
            let Value::Object(mut members) = value else {
                continue;
            };
            let is_main = main_location_id.is_some_and(|main_id| main_id == id.to_string());
            let mut location =
                LocationExport::new(id, &mut members, is_main, has_siblings, conversions);
            let first_entry = parent.entries.len();
            for (property, value) in members.into_vec() {
                location.import_member(property, value, parent, conversions, options);
            }
            location.write_to(self, parent, first_entry, uid.unwrap_or_default(), options);
        }
    }
}

impl ICalendarComponent {
    pub(super) fn import_virtual_locations<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        locations: Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        options: &mut ExportContext<'_, B>,
    ) {
        for (id, value) in locations.into_vec() {
            let mut entry = ICalendarEntry::new(ICalendarProperty::Conference);
            let mut is_uuid5_key = false;
            let mut references_key = false;

            for (property, value) in value.into_expanded_object() {
                match (property, value) {
                    (Key::Property(JSCalendarProperty::Features), Value::Object(features)) => {
                        let vendor_features = entry.add_set_params(
                            ICalendarParameterName::Feature,
                            features,
                            |property| match property {
                                JSCalendarProperty::VirtualLocationFeature(feature) => {
                                    Some(ICalendarParameterValue::Feature((*feature).into()))
                                }
                                _ => None,
                            },
                        );
                        if !vendor_features.is_empty() {
                            references_key = true;
                            self.insert_set_jsprop::<I, B>(
                                &mut options.output,
                                &[
                                    JSCalendarProperty::VirtualLocations::<I>
                                        .to_string()
                                        .as_ref(),
                                    id.to_string().as_ref(),
                                    JSCalendarProperty::Features::<I>.to_string().as_ref(),
                                ],
                                vendor_features,
                                JSPropSet::of(
                                    entry.has_parameter(&ICalendarParameterName::Feature),
                                ),
                            );
                        }
                    }
                    (Key::Property(JSCalendarProperty::Name), Value::Str(text)) => {
                        entry
                            .params
                            .push(ICalendarParameter::label(text.into_owned()));
                    }
                    (Key::Property(JSCalendarProperty::Uri), Value::Str(text)) => {
                        is_uuid5_key = id.is_uuid5_of(text.as_bytes());
                        entry
                            .values
                            .push(ICalendarValue::Uri(Uri::parse(text.into_owned())));
                    }
                    (
                        Key::Property(JSCalendarProperty::Type | JSCalendarProperty::ICalendar),
                        _,
                    ) => {}
                    (property, value) => {
                        references_key |= self.insert_jsprop(
                            &mut options.output,
                            &[
                                JSCalendarProperty::VirtualLocations::<I>
                                    .to_string()
                                    .as_ref(),
                                id.to_string().as_ref(),
                                property.to_string().as_ref(),
                            ],
                            value,
                        );
                    }
                }
            }

            if !is_uuid5_key || references_key {
                entry.add_param(ICalendarParameter::jsid(id.into_string()));
            }

            self.entries.push(
                entry
                    .import_converted(
                        &[JSCalendarProperty::VirtualLocations],
                        conversions,
                        &mut options.output,
                    )
                    .with_uri_value_type(),
            );
        }
    }
}

impl<'x, I: JSCalendarId, B: JSCalendarId> LocationExport<'x, I, B> {
    fn new(
        id: Key<'x, JSCalendarProperty<I>>,
        members: &mut Map<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        is_main: bool,
        has_siblings: bool,
        root_conversions: &mut Option<ConvertedComponent<'_, I, B>>,
    ) -> Self {
        let conversions = ConvertedComponent::build(members);
        let coordinates = members
            .lookup(&Key::Property(JSCalendarProperty::Coordinates))
            .and_then(Value::as_str);
        let is_uuid5_key = members
            .lookup(&Key::Property(JSCalendarProperty::Name))
            .and_then(Value::as_str)
            .or_else(|| coordinates.clone())
            .is_some_and(|text| id.is_uuid5_of(text.as_bytes()));
        let needs_component = conversions
            .as_ref()
            .is_some_and(|conversions| conversions.name.is_location())
            || members.needs_component()
            || is_main != has_siblings
            || coordinates.is_some_and(|coordinates| {
                ICalendarValue::geo(&coordinates).is_none()
                    || !root_conversions
                        .as_mut()
                        .is_some_and(|root| root.has_geo(&id.to_string()))
            });
        LocationExport {
            id,
            is_derived: needs_component && (is_main || (!has_siblings && conversions.is_none())),
            conversions,
            component: needs_component
                .then(|| ICalendarComponent::new(ICalendarComponentType::VLocation)),
            is_uuid5_key,
            references_key: false,
        }
    }

    fn jsid(&self) -> Option<ICalendarParameter> {
        (!self.is_uuid5_key || self.is_derived)
            .then(|| ICalendarParameter::jsid(self.id.to_string().into_owned()))
    }

    fn import_member(
        &mut self,
        property: Key<'_, JSCalendarProperty<I>>,
        value: Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        parent: &mut ICalendarComponent,
        root_conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        options: &mut ExportContext<'_, B>,
    ) {
        match (property, value) {
            (Key::Property(JSCalendarProperty::LocationTypes), Value::Object(types)) => {
                if let Some(component) = &mut self.component {
                    component.entries.push(
                        ICalendarEntry::new(ICalendarProperty::LocationType)
                            .import_converted(
                                &[JSCalendarProperty::LocationTypes],
                                &mut self.conversions,
                                &mut options.output,
                            )
                            .with_values(
                                types
                                    .into_expanded_boolean_set()
                                    .map(|value| ICalendarValue::Text(value.into_string())),
                            ),
                    );
                }
            }
            (Key::Property(JSCalendarProperty::Name), Value::Str(text)) => {
                if let Some(component) = &mut self.component {
                    component.entries.push(
                        ICalendarEntry::new(ICalendarProperty::Name)
                            .import_converted(
                                &[JSCalendarProperty::Name],
                                &mut self.conversions,
                                &mut options.output,
                            )
                            .with_value(text.as_ref().to_string()),
                    );
                }

                if self.component.is_none() || self.is_derived {
                    parent.entries.push(
                        ICalendarEntry::new(ICalendarProperty::Location)
                            .with_param_opt(self.jsid())
                            .with_param_opt(
                                self.is_derived.then(|| ICalendarParameter::derived(true)),
                            )
                            .with_value(text.into_owned())
                            .import_converted(
                                &[JSCalendarProperty::Locations, JSCalendarProperty::Name],
                                root_conversions,
                                &mut options.output,
                            ),
                    );
                }
            }
            (Key::Property(JSCalendarProperty::Description), Value::Str(text)) => {
                if let Some(component) = &mut self.component {
                    component.entries.push(
                        ICalendarEntry::new(ICalendarProperty::Description)
                            .import_converted(
                                &[JSCalendarProperty::Description],
                                &mut self.conversions,
                                &mut options.output,
                            )
                            .with_value(text.into_owned()),
                    );
                }
            }
            (Key::Property(JSCalendarProperty::Coordinates), Value::Str(text)) => {
                let geo = ICalendarValue::geo(&text);
                if let Some(component) = &mut self.component {
                    let entry = ICalendarEntry::new(ICalendarProperty::Coordinates)
                        .import_converted(
                            &[JSCalendarProperty::Coordinates],
                            &mut self.conversions,
                            &mut options.output,
                        );
                    component.entries.push(match geo.clone() {
                        Some(geo) if entry.name == ICalendarProperty::Geo => entry.with_values(geo),
                        _ => ICalendarEntry {
                            name: ICalendarProperty::Coordinates,
                            ..entry
                        }
                        .with_value(Uri::parse(text.into_owned()))
                        .with_uri_value_type(),
                    });
                    if let Some(geo) = geo.filter(|_| self.is_derived) {
                        parent.entries.push(
                            ICalendarEntry::new(ICalendarProperty::Geo)
                                .with_param(ICalendarParameter::derived(true))
                                .with_values(geo),
                        );
                    }
                } else if let Some(geo) = geo {
                    parent.entries.push(
                        ICalendarEntry::new(ICalendarProperty::Geo)
                            .with_param_opt(self.jsid())
                            .with_values(geo)
                            .import_converted(
                                &[
                                    JSCalendarProperty::Locations,
                                    JSCalendarProperty::Coordinates,
                                ],
                                root_conversions,
                                &mut options.output,
                            ),
                    );
                }
            }
            (Key::Property(JSCalendarProperty::Links), Value::Object(links)) => {
                if let Some(component) = &mut self.component {
                    component.import_links(links, &mut self.conversions, options);
                }
            }
            (Key::Property(JSCalendarProperty::Type | JSCalendarProperty::ICalendar), _) => {}
            (property, value) => {
                if let Some(component) = &mut self.component {
                    component.insert_jsprop(
                        &mut options.output,
                        &[property.to_string().as_ref()],
                        value,
                    );
                } else {
                    self.references_key |= parent.insert_jsprop(
                        &mut options.output,
                        &[
                            JSCalendarProperty::Locations::<I>.to_string().as_ref(),
                            self.id.to_string().as_ref(),
                            property.to_string().as_ref(),
                        ],
                        value,
                    );
                }
            }
        }
    }

    fn write_to(
        self,
        ical: &mut ICalendar,
        parent: &mut ICalendarComponent,
        first_entry: usize,
        parent_uid: &str,
        options: &mut ExportContext<'_, B>,
    ) {
        if self.references_key {
            for entry in parent.entries.iter_mut().skip(first_entry).filter(|entry| {
                entry.name != ICalendarProperty::Jsprop
                    && !entry.has_parameter(&ICalendarParameterName::Jsid)
            }) {
                entry.add_param(ICalendarParameter::jsid(self.id.to_string().into_owned()));
            }
        }

        if let Some(mut component) = self.component {
            let id = self.id.into_string();
            if let Some(conversions) = self.conversions {
                component = conversions.apply_conversions(component, ical, &mut options.output);
            }
            if !component.has_property(&ICalendarProperty::Uid) {
                let uid = if Uuid::try_parse(&id).is_ok() {
                    Some(id.clone())
                } else {
                    options.output.component_uid(parent_uid, &id)
                };
                component.entries.extend(
                    uid.map(|uid| ICalendarEntry::new(ICalendarProperty::Uid).with_value(uid)),
                );
            }
            if !self.is_uuid5_key {
                component
                    .entries
                    .push(ICalendarEntry::new(ICalendarProperty::Jsid).with_value(id));
            }
            parent.component_ids.push(ical.push_component(component));
        }
    }
}
