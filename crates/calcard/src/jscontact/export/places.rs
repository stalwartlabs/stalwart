/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{jsprop::ordered::OrderedMap, timezone::Tz},
    jscontact::{
        JSContactId, JSContactProperty,
        export::{
            State, names::ADDRESS_PARTS, props::JSContactValueExt, structured::StructuredValue,
        },
    },
    vcard::{VCardEntry, VCardParameter, VCardParameterName, VCardProperty, VCardValue},
};
use jmap_tools::Key;
use smallvec::SmallVec;
use std::{borrow::Cow, mem, str::FromStr};

const FIXED_ZONES: &str = "Etc/";

#[derive(Default)]
pub(super) struct AddressPlaces {
    is_tracked: bool,
    first_addresses: OrderedMap<Place, PlaceMembers>,
    lone_places: Vec<LonePlace>,
}

pub(super) struct LonePlace {
    id: String,
    lines: PlaceLines,
}

pub(super) type PlaceLines = SmallVec<PlaceLine, 2>;

pub(super) struct PlaceLine {
    member: PlaceMember,
    value: String,
    is_text: bool,
    position: usize,
    place: Place,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PlaceMember {
    TimeZone,
    Coordinates,
}

#[derive(Default, PartialEq, Eq, Hash)]
struct Place {
    group: Option<String>,
    alt_id: Option<String>,
}

#[derive(Default)]
struct PlaceMembers {
    time_zone: bool,
    coordinates: bool,
}

impl PlaceMember {
    pub(super) fn to_param(self, value: String) -> VCardParameter {
        match self {
            PlaceMember::TimeZone => VCardParameter::tz(value),
            PlaceMember::Coordinates => VCardParameter::geo(value),
        }
    }

    fn to_property<I: JSContactId>(self) -> JSContactProperty<I> {
        match self {
            PlaceMember::TimeZone => JSContactProperty::TimeZone,
            PlaceMember::Coordinates => JSContactProperty::Coordinates,
        }
    }
}

impl PlaceLine {
    fn into_entry(self) -> VCardEntry {
        match self.member {
            PlaceMember::TimeZone => {
                let offset = Some(self.value.as_str())
                    .filter(|name| !self.is_text && name.starts_with(FIXED_ZONES))
                    .and_then(|name| Tz::from_str(name).ok())
                    .map(|tz| tz.offset_parts());
                VCardEntry::new(VCardProperty::Tz).with_value(
                    offset
                        .map_or_else(|| VCardValue::Text(self.value), VCardValue::PartialDateTime),
                )
            }
            PlaceMember::Coordinates => VCardEntry::new(VCardProperty::Geo).with_value(self.value),
        }
    }
}

impl PlaceMembers {
    fn new(entry: &VCardEntry, lines: &PlaceLines) -> Self {
        let mut members = Self::default();
        for param in &entry.params {
            match param.name {
                VCardParameterName::Tz => members.time_zone = true,
                VCardParameterName::Geo => members.coordinates = true,
                _ => {}
            }
        }
        for line in lines {
            match line.member {
                PlaceMember::TimeZone => members.time_zone = true,
                PlaceMember::Coordinates => members.coordinates = true,
            }
        }
        members
    }

    fn contains(&self, member: PlaceMember) -> bool {
        match member {
            PlaceMember::TimeZone => self.time_zone,
            PlaceMember::Coordinates => self.coordinates,
        }
    }
}

impl LonePlace {
    fn has_alt_id(&self) -> bool {
        self.lines
            .first()
            .is_some_and(|line| line.place.alt_id.is_some())
    }
}

impl AddressPlaces {
    pub(super) fn push_lone(&mut self, id: String, lines: PlaceLines) {
        self.lone_places.push(LonePlace { id, lines });
    }

    fn is_read_alone(&self, lines: &PlaceLines) -> bool {
        matches!(
            lines.as_slice(),
            [line] if self
                .first_addresses
                .get(&line.place)
                .is_none_or(|members| members.contains(line.member))
        )
    }
}

impl<'x, I: JSContactId, B: JSContactId> State<'x, I, B> {
    pub(super) fn address_places(&self) -> AddressPlaces {
        AddressPlaces {
            is_tracked: self.language.is_none()
                && self.converted_props.iter().any(|(keys, _)| {
                    matches!(
                        keys.as_slice(),
                        [
                            Key::Property(JSContactProperty::Addresses),
                            _,
                            Key::Property(
                                JSContactProperty::TimeZone | JSContactProperty::Coordinates
                            ),
                        ]
                    )
                }),
            ..Default::default()
        }
    }

    pub(super) fn place_line(
        &self,
        places: &AddressPlaces,
        id: &Key<'_, JSContactProperty<I>>,
        member: PlaceMember,
        value: Cow<'_, str>,
    ) -> Result<PlaceLine, VCardParameter> {
        let value = value.into_owned();
        let position = places
            .is_tracked
            .then(|| {
                self.converted_position(JSContactProperty::Addresses, id, member.to_property())
            })
            .flatten();
        match position.and_then(|position| Some((position, self.converted_props.get(position)?))) {
            Some((position, (_, converted))) => Ok(PlaceLine {
                member,
                value,
                is_text: converted
                    .text_param("value")
                    .is_some_and(|value_type| value_type.eq_ignore_ascii_case("text")),
                position,
                place: Place {
                    group: converted.text_param("group").map(Cow::into_owned),
                    alt_id: converted.text_param("altid").map(Cow::into_owned),
                },
            }),
            None => Err(member.to_param(value)),
        }
    }

    pub(super) fn insert_place_lines(&mut self, lines: PlaceLines, places: &mut AddressPlaces) {
        if !places.is_tracked {
            return;
        }
        let Some(mut address) = self.vcard.entries.pop() else {
            return;
        };
        let place = Place {
            group: address.group.clone(),
            alt_id: address.alt_id().map(str::to_string),
        };
        let is_first = address.language().is_none() && !places.first_addresses.contains_key(&place);
        let (lines, moved) = lines
            .into_iter()
            .partition::<PlaceLines, _>(|line| is_first && line.place == place);
        address.params.extend(
            moved
                .into_iter()
                .map(|line| line.member.to_param(line.value)),
        );
        let members = if is_first {
            PlaceMembers::new(&address, &lines)
        } else {
            PlaceMembers::default()
        };
        places.first_addresses.insert_if_absent(place, members);
        for line in lines {
            self.insert_member(line.position, line.into_entry());
        }
        self.vcard.entries.push(address);
    }

    pub(super) fn insert_lone_places(&mut self, mut places: AddressPlaces) {
        let mut lone_places = mem::take(&mut places.lone_places);
        lone_places.sort_by_key(|lone| {
            !lone.has_alt_id() || (!self.defaults.is_tracked && places.is_read_alone(&lone.lines))
        });
        for LonePlace { id, mut lines } in lone_places {
            if !self.defaults.is_tracked
                && places.is_read_alone(&lines)
                && let Some(line) = lines.pop()
            {
                self.insert_member(
                    line.position,
                    line.into_entry().with_param(VCardParameter::prop_id(id)),
                );
                continue;
            }

            let group = lines.first_mut().and_then(|line| line.place.group.take());
            let mut params = lines
                .into_iter()
                .map(|line| line.member.to_param(line.value))
                .collect::<Vec<_>>();
            params.push(VCardParameter::prop_id(id));
            let mut address =
                StructuredValue::new(ADDRESS_PARTS).into_entry(VCardProperty::Adr, params);
            address.group = group.clone();
            places.first_addresses.insert_if_absent(
                Place {
                    group,
                    alt_id: None,
                },
                PlaceMembers::new(&address, &PlaceLines::new()),
            );
            self.push_entry(address);
        }
    }
}
