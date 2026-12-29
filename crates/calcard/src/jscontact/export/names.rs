/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::IanaType,
    jscontact::{
        JSContactId, JSContactKind, JSContactProperty, JSContactValue,
        export::{
            State,
            localizations::{DefaultComponents, Positions},
            places::{AddressPlaces, PlaceLines, PlaceMember},
            props::JSContactValueExt,
            structured::{ComponentsPath, StructuredValue},
        },
    },
    vcard::{VCardEntry, VCardParameter, VCardPhonetic, VCardProperty},
};
use jmap_tools::{Key, Value};

const NAME_PARTS: usize = 7;
pub(super) const ADDRESS_PARTS: usize = 18;

impl<'x, I: JSContactId, B: JSContactId> State<'x, I, B> {
    pub(super) fn export_name(
        &mut self,
        name: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) {
        let mut params = Vec::new();
        let mut structured = StructuredValue::new(NAME_PARTS);

        for (member, value) in name.into_expanded_object() {
            match member {
                Key::Property(JSContactProperty::Components) => {
                    let mut positions = self.defaults.name.positions;
                    self.import_components(
                        &mut structured,
                        value,
                        ComponentsPath {
                            object: &[&Key::Property(JSContactProperty::Name)],
                            position_of: JSContactKind::to_vcard_n_pos,
                        },
                        &mut positions,
                    );
                    self.defaults.name.positions = positions;
                }
                Key::Property(JSContactProperty::Full) => {
                    if let Some(text) = value.into_owned_string() {
                        self.has_full_name = true;
                        self.insert_vcard(
                            &[JSContactProperty::Name, JSContactProperty::Full],
                            VCardEntry::new(VCardProperty::Fn).with_value(text),
                        );
                    }
                }
                Key::Property(JSContactProperty::SortAs) => {
                    params.extend(self.import_sort_as(value));
                }
                Key::Property(JSContactProperty::PhoneticSystem) => {
                    if let Ok(system) = IanaType::<VCardPhonetic, String>::try_from(value) {
                        params.push(VCardParameter::phonetic(system));
                    }
                }
                Key::Property(JSContactProperty::PhoneticScript) => {
                    if let Some(script) = value.into_owned_string() {
                        params.push(VCardParameter::script(script));
                    }
                }
                Key::Property(JSContactProperty::DefaultSeparator) => {
                    structured.keep_own_separator();
                    if let Some(separator) = value.into_owned_string() {
                        structured.set_default_separator(separator);
                    }
                }
                Key::Property(JSContactProperty::IsOrdered) => {
                    if value != Value::Bool(true) {
                        structured.keep_own_separator();
                    }
                }
                member => {
                    self.insert_jsprop(
                        &[
                            JSContactProperty::Name::<I>.to_string().as_ref(),
                            member.to_string().as_ref(),
                        ],
                        value,
                    );
                }
            }
        }

        if self.language.is_some() {
            structured.inherit_separator(&self.defaults.name, &mut self.output);
        } else if self.defaults.is_tracked {
            self.defaults.name.separator = structured.default_separator().map(str::to_string);
        }

        if !self.has_full_name {
            let full = structured.full_text(&mut self.output);
            if !full.is_empty() {
                self.insert_derived_full_name(full);
                self.has_full_name = true;
            }
        }

        if structured.is_empty() && params.is_empty() {
            return;
        }

        structured.append_part(5, 0);
        structured.append_part(6, 4);
        self.insert_vcard(
            &[JSContactProperty::Name, JSContactProperty::Components],
            structured.into_entry(VCardProperty::N, params),
        );
    }

    pub(super) fn insert_derived_full_name(&mut self, full: String) {
        self.insert_vcard(
            &[JSContactProperty::Name, JSContactProperty::Full],
            VCardEntry::new(VCardProperty::Fn)
                .with_param(VCardParameter::derived(true))
                .with_value(full),
        );
    }

    fn import_sort_as(
        &mut self,
        sort_as: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) -> Option<VCardParameter> {
        let mut surname = None;
        let mut given = None;

        for (key, value) in sort_as.into_expanded_object() {
            match key {
                Key::Property(JSContactProperty::SortAsKind(JSContactKind::Surname)) => {
                    surname = value.into_string();
                }
                Key::Property(JSContactProperty::SortAsKind(JSContactKind::Given)) => {
                    given = value.into_string();
                }
                key => {
                    self.insert_jsprop(
                        &[
                            JSContactProperty::Name::<I>.to_string().as_ref(),
                            JSContactProperty::SortAs::<I>.to_string().as_ref(),
                            key.to_string().as_ref(),
                        ],
                        value,
                    );
                }
            }
        }

        let sort_as = match (surname, given) {
            (Some(surname), Some(given)) => format!("{surname},{given}"),
            (surname, given) => surname.or(given)?.into_owned(),
        };
        Some(VCardParameter::sort_as(sort_as))
    }

    pub(super) fn export_addresses(
        &mut self,
        addresses: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) {
        let mut places = self.address_places();
        for (id, address) in addresses.into_expanded_object() {
            self.export_address(id, address, &mut places);
        }
        self.insert_lone_places(places);
    }

    fn export_address(
        &mut self,
        id: Key<'x, JSContactProperty<I>>,
        address: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
        places: &mut AddressPlaces,
    ) {
        let property = JSContactProperty::<I>::Addresses;
        let members = address.as_object().map_or(0, |address| address.len());
        let entries = self.vcard.entries.len();
        let mut params = Vec::new();
        let mut structured = StructuredValue::new(ADDRESS_PARTS);
        let mut timezone = None;
        let mut geo = None;

        for (member, value) in address.into_expanded_object() {
            match member {
                Key::Property(JSContactProperty::Components) => {
                    let mut positions = self
                        .defaults
                        .addresses
                        .get(id.to_string().as_ref())
                        .map_or_else(Positions::default, |default| default.positions);
                    self.import_components(
                        &mut structured,
                        value,
                        ComponentsPath {
                            object: &[&Key::Property(JSContactProperty::Addresses), &id],
                            position_of: JSContactKind::to_vcard_adr_pos,
                        },
                        &mut positions,
                    );
                    if self.defaults.is_tracked && self.language.is_none() {
                        self.defaults.addresses.upsert(
                            id.to_string().into_owned(),
                            DefaultComponents::default,
                            |default| default.positions = positions,
                        );
                    }
                }
                Key::Property(JSContactProperty::Full) => {
                    if let Some(full) = value.into_owned_string() {
                        params.push(VCardParameter::label(full));
                    }
                }
                Key::Property(JSContactProperty::Coordinates) => {
                    geo = value.into_string();
                }
                Key::Property(JSContactProperty::TimeZone) => {
                    timezone = value.into_string();
                }
                Key::Property(JSContactProperty::CountryCode) => {
                    if let Some(country) = value.into_owned_string() {
                        params.push(VCardParameter::cc(country));
                    }
                }
                Key::Property(JSContactProperty::PhoneticSystem) => {
                    if let Ok(system) = IanaType::<VCardPhonetic, String>::try_from(value) {
                        params.push(VCardParameter::phonetic(system));
                    }
                }
                Key::Property(JSContactProperty::PhoneticScript) => {
                    if let Some(script) = value.into_owned_string() {
                        params.push(VCardParameter::script(script));
                    }
                }
                Key::Property(JSContactProperty::Contexts) => {
                    self.convert_types(
                        &VCardProperty::Adr,
                        [property.to_string().as_ref(), id.to_string().as_ref()],
                        JSContactProperty::Contexts,
                        value,
                        &mut params,
                    );
                }
                Key::Property(JSContactProperty::DefaultSeparator) => {
                    structured.keep_own_separator();
                    if let Some(separator) = value.into_owned_string() {
                        structured.set_default_separator(separator);
                    }
                }
                Key::Property(JSContactProperty::IsOrdered) => {
                    if value != Value::Bool(true) {
                        structured.keep_own_separator();
                    }
                }
                member => {
                    let pref = match member {
                        Key::Property(JSContactProperty::Pref) => value.as_pref(),
                        _ => None,
                    };
                    if let Some(pref) = pref {
                        params.push(VCardParameter::pref(pref));
                    } else {
                        self.insert_unknown_member(&property, &id, &member, value);
                    }
                }
            }
        }

        if self.language.is_some() {
            if let Some(default) = self.defaults.addresses.get(id.to_string().as_ref()) {
                structured.inherit_separator(default, &mut self.output);
            }
        } else if let Some(separator) = structured.default_separator()
            && let Some(default) = self.defaults.addresses.get_mut(id.to_string().as_ref())
        {
            default.separator = Some(separator.to_string());
        }

        let mut lines = PlaceLines::new();
        for (member, value) in [
            (PlaceMember::TimeZone, timezone),
            (PlaceMember::Coordinates, geo),
        ] {
            let Some(value) = value else {
                continue;
            };
            match self.place_line(places, &id, member, value) {
                Ok(line) => lines.push(line),
                Err(param) => params.push(param),
            }
        }

        if lines.is_empty() {
            let has_jsprops = self.language.is_none() && self.vcard.entries.len() > entries;
            if structured.is_empty() && params.is_empty() && !has_jsprops {
                return;
            }
        } else if lines.len() == members
            && self
                .converted_position(property, &id, JSContactProperty::Components)
                .is_none()
        {
            places.push_lone(id.into_string(), lines);
            return;
        }
        params.push(VCardParameter::prop_id(id.into_string()));

        structured.combine_parts(&[7, 8, 9, 12], 1);
        structured.combine_parts(&[10, 11, 13, 17, 16, 14, 15], 2);
        self.insert_vcard(
            &[JSContactProperty::Addresses, JSContactProperty::Components],
            structured.into_entry(VCardProperty::Adr, params),
        );
        self.insert_place_lines(lines, places);
    }
}
