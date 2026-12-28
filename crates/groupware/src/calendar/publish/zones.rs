/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    component::PropertyLine,
    times::{PublishedTimes, TimeUse, Written},
};
use calcard::{
    common::timezone::Tz,
    icalendar::{
        ArchivedICalendar, ArchivedICalendarComponent, ArchivedICalendarComponentType,
        ArchivedICalendarProperty, ICalendar, ICalendarComponent, ICalendarComponentType,
        ICalendarProperty,
    },
};
use std::str::FromStr;
use store::{
    ahash::{AHashMap, AHashSet},
    xxhash_rust::xxh3::Xxh3,
};

const REQUIRED_PROPERTIES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ZoneName<'x> {
    Original,
    Renamed(&'x str),
    Floating,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ZoneNaming {
    Original,
    Anonymous,
}

#[derive(Debug, Clone, Copy)]
pub struct ZoneRange {
    pub from: i64,
    pub to: i64,
}

#[derive(Debug, Clone, Copy)]
enum EventZone {
    Defined(usize),
    Named(ZoneName<'static>),
    Copied(u128),
}

pub(super) struct PublishedZones {
    range: ZoneRange,
    known: AHashMap<String, ZoneName<'static>>,
    naming: ZoneNaming,
    of_event: Option<AHashMap<String, EventZone>>,
    copied: AHashMap<u128, String>,
    defined: AHashSet<String>,
}

impl PublishedZones {
    pub fn new(range: ZoneRange) -> Self {
        PublishedZones {
            range,
            known: AHashMap::new(),
            naming: ZoneNaming::Anonymous,
            of_event: None,
            copied: AHashMap::new(),
            defined: AHashSet::new(),
        }
    }

    pub fn start_event(&mut self, naming: ZoneNaming) {
        self.naming = naming;
        self.of_event = None;
    }

    pub fn resolve(
        &mut self,
        event: &ArchivedICalendar,
        tz_id: &str,
        out: &mut String,
    ) -> trc::Result<ZoneName<'_>> {
        if let Some(name) = self.known.get(tz_id) {
            return Ok(*name);
        }
        let zones = self.of_event.get_or_insert_with(|| event.defined_zones());
        let zone = match zones.get(tz_id).copied() {
            Some(EventZone::Defined(index)) => {
                let zone = match Tz::from_str(tz_id) {
                    Ok(tz) => EventZone::Named(self.generate_known(tz, tz_id, out)),
                    Err(()) => self.define(event, index, tz_id, out)?,
                };
                if let Some(zones) = &mut self.of_event {
                    zones.insert(tz_id.to_string(), zone);
                }
                zone
            }
            Some(zone) => zone,
            None => EventZone::Named(
                Tz::from_str(tz_id)
                    .map_or(ZoneName::Floating, |tz| self.generate_known(tz, tz_id, out)),
            ),
        };
        Ok(match zone {
            EventZone::Named(name) => name,
            EventZone::Copied(digest) => match self.copied.get(&digest) {
                Some(name) if name != tz_id => ZoneName::Renamed(name),
                Some(_) => ZoneName::Original,
                None => ZoneName::Floating,
            },
            EventZone::Defined(_) => ZoneName::Floating,
        })
    }

    fn define(
        &mut self,
        event: &ArchivedICalendar,
        index: usize,
        tz_id: &str,
        out: &mut String,
    ) -> trc::Result<EventZone> {
        let Some(zone) = event.components.get(index) else {
            return Ok(EventZone::Named(ZoneName::Floating));
        };
        match zone.timezone() {
            Some((_, tz)) if tz.iana_name().is_some() => {
                Ok(EventZone::Named(self.generate(tz, tz_id, out)))
            }
            _ => self.copy(event, zone, tz_id, out),
        }
    }

    fn generate_known(&mut self, tz: Tz, tz_id: &str, out: &mut String) -> ZoneName<'static> {
        let name = self.generate(tz, tz_id, out);
        self.known.insert(tz_id.to_string(), name);
        name
    }

    fn generate(&mut self, tz: Tz, tz_id: &str, out: &mut String) -> ZoneName<'static> {
        let Some(name) = tz.iana_name() else {
            return ZoneName::Floating;
        };
        if !self.defined.contains(name) {
            self.defined.insert(name.to_string());
            self.range.write_timezone(name, out);
        }
        if name == tz_id {
            ZoneName::Original
        } else {
            ZoneName::Renamed(name)
        }
    }

    fn copy(
        &mut self,
        event: &ArchivedICalendar,
        zone: &ArchivedICalendarComponent,
        tz_id: &str,
        out: &mut String,
    ) -> trc::Result<EventZone> {
        let observances = self.naming.copy_observances(event, zone)?;
        if observances.is_empty() {
            return Ok(EventZone::Named(ZoneName::Floating));
        }
        let mut hasher = Xxh3::new();
        if self.naming == ZoneNaming::Original {
            hasher.update(tz_id.as_bytes());
            hasher.update(&[0]);
        }
        hasher.update(observances.as_bytes());
        let digest = hasher.digest128();

        self.copied.entry(digest).or_insert_with(|| {
            let name = match self.naming {
                ZoneNaming::Original if !self.defined.contains(tz_id) => tz_id.to_string(),
                ZoneNaming::Original => format!("{tz_id}-{digest:032x}"),
                ZoneNaming::Anonymous => format!("Zone-{digest:032x}"),
            };
            self.defined.insert(name.clone());
            out.push_str("BEGIN:VTIMEZONE\r\n");
            out.push_str(&ICalendarProperty::Tzid.content_line(&name));
            out.push_str(&observances);
            out.push_str("END:VTIMEZONE\r\n");
            name
        });
        Ok(EventZone::Copied(digest))
    }
}

trait DefinedZones {
    fn defined_zones(&self) -> AHashMap<String, EventZone>;
}

impl DefinedZones for ArchivedICalendar {
    fn defined_zones(&self) -> AHashMap<String, EventZone> {
        let mut zones = AHashMap::new();
        for (index, component) in self.components.iter().enumerate() {
            if matches!(
                component.component_type,
                ArchivedICalendarComponentType::VTimezone
            ) && let Some(tz_id) = component.timezone_id()
            {
                zones
                    .entry(tz_id.to_string())
                    .or_insert(EventZone::Defined(index));
            }
        }
        zones
    }
}

impl ZoneRange {
    fn write_timezone(self, tz_id: &str, out: &mut String) {
        let mut calendar = ICalendar {
            components: vec![ICalendarComponent::new(ICalendarComponentType::VCalendar)],
        };
        if calendar.add_timezone(tz_id, self.from, self.to).is_none() {
            return;
        }
        let mut components = calendar.components.iter().skip(1);
        let Some(zone) = components.next() else {
            return;
        };
        out.push_str("BEGIN:VTIMEZONE\r\n");
        zone.write_entries(out);
        for observance in components {
            write_boundary("BEGIN", observance.component_type.as_str(), out);
            observance.write_entries(out);
            write_boundary("END", observance.component_type.as_str(), out);
        }
        out.push_str("END:VTIMEZONE\r\n");
    }
}

trait ComponentLines {
    fn write_entries(&self, out: &mut String);
}

impl ComponentLines for ICalendarComponent {
    fn write_entries(&self, out: &mut String) {
        for entry in &self.entries {
            let _ = entry.write_to(out);
        }
    }
}

impl ZoneNaming {
    fn copy_observances(
        self,
        event: &ArchivedICalendar,
        zone: &ArchivedICalendarComponent,
    ) -> trc::Result<String> {
        let mut out = String::new();
        for observance in zone
            .component_ids
            .iter()
            .filter_map(|id| event.components.get(id.to_native() as usize))
            .filter(|component| {
                matches!(
                    component.component_type,
                    ArchivedICalendarComponentType::Standard
                        | ArchivedICalendarComponentType::Daylight
                )
            })
        {
            let start = out.len();
            let mut required = 0;
            write_boundary("BEGIN", observance.component_type.as_str(), &mut out);
            for entry in observance.entries.iter() {
                match &entry.name {
                    ArchivedICalendarProperty::Dtstart
                    | ArchivedICalendarProperty::Tzoffsetfrom
                    | ArchivedICalendarProperty::Tzoffsetto => {
                        if entry.write_times(ZoneName::Floating, TimeUse::Original, &mut out)?
                            == Written::Yes
                        {
                            required += 1;
                        }
                    }
                    ArchivedICalendarProperty::Rrule | ArchivedICalendarProperty::Rdate => {
                        entry.write_times(ZoneName::Floating, TimeUse::Original, &mut out)?;
                    }
                    ArchivedICalendarProperty::Tzname if self == ZoneNaming::Original => {
                        if let Some(name) = entry.values.first().and_then(|value| value.as_text()) {
                            out.push_str(&ICalendarProperty::Tzname.content_line(name));
                        }
                    }
                    _ => {}
                }
            }
            if required == REQUIRED_PROPERTIES {
                write_boundary("END", observance.component_type.as_str(), &mut out);
            } else {
                out.truncate(start);
            }
        }
        Ok(out)
    }
}

fn write_boundary(keyword: &str, name: &str, out: &mut String) {
    out.push_str(keyword);
    out.push(':');
    out.push_str(name);
    out.push_str("\r\n");
}
