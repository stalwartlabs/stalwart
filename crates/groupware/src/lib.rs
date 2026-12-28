/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#![warn(clippy::large_futures)]

use calcard::{
    common::timezone::Tz,
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarEntry, ICalendarParameter, ICalendarParameterValue,
    },
    vcard::{VCard, VCardVersion},
};
pub use common::storage::dav::RFC_3986;
use common::{GroupwareResources, Server};
use percent_encoding::percent_decode_str;
use std::{borrow::Cow, time::Duration};
use types::{
    collection::{Collection, SyncCollection},
    metadata::MetadataKinds,
};

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
pub(crate) mod archive;
// SPDX-SnippetEnd
pub mod cache;
pub mod calendar;
pub mod contact;
pub mod file;
pub mod metadata;
pub mod removal;
pub mod scheduling;
pub mod transfer;
pub mod write;

pub const METADATA_KINDS: MetadataKinds = MetadataKinds::JMAP.union(MetadataKinds::DAV);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DavResourceName {
    Card,
    Cal,
    File,
    Principal,
    Scheduling,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposal {
    Archive,
    Discard,
}

impl Disposal {
    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    pub fn retention(self, server: &Server, collection: Collection) -> Option<Duration> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if self == Disposal::Archive {
            return server.deleted_items_retention(collection);
        }
        // SPDX-SnippetEnd
        None
    }
}

pub struct SizeWriter(usize);

impl std::fmt::Write for SizeWriter {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        self.0 += text.len();
        Ok(())
    }
}

impl SizeWriter {
    pub fn ical(ical: &ICalendar) -> usize {
        let mut writer = SizeWriter(0);
        let _ = ical.write_to(&mut writer);
        writer.0
    }

    pub fn ical_component(component: &ICalendarComponent) -> usize {
        "BEGIN:\r\nEND:\r\n".len()
            + 2 * component.component_type.as_str().len()
            + SizeWriter::ical_entries(&component.entries)
    }

    pub fn ical_parameter(parameter: &ICalendarParameter) -> usize {
        let value_size = match &parameter.value {
            ICalendarParameterValue::Uri(uri) => uri.size(),
            value => value.as_text().map_or(0, str::len),
        };
        ";=".len() + parameter.name.as_str().len() + value_size
    }

    pub fn ical_entries(entries: &[ICalendarEntry]) -> usize {
        let mut writer = SizeWriter(0);
        for entry in entries {
            let _ = entry.write_to(&mut writer);
        }
        writer.0
    }

    pub fn vcard(vcard: &VCard, version: VCardVersion) -> usize {
        let mut writer = SizeWriter(0);
        let _ = vcard.write_to(&mut writer, version);
        writer.0
    }
}

#[derive(Default)]
pub struct MetaHasher(store::xxhash_rust::xxh3::Xxh3);

impl MetaHasher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bytes(&mut self, value: &[u8]) -> &mut Self {
        self.0.update(&(value.len() as u64).to_le_bytes());
        self.0.update(value);
        self
    }

    pub fn str(&mut self, value: &str) -> &mut Self {
        self.bytes(value.as_bytes())
    }

    pub fn opt_str(&mut self, value: Option<&str>) -> &mut Self {
        match value {
            Some(value) => {
                self.0.update(&[1]);
                self.str(value)
            }
            None => {
                self.0.update(&[0]);
                self
            }
        }
    }

    pub fn u8(&mut self, value: u8) -> &mut Self {
        self.0.update(&[value]);
        self
    }

    pub fn u16(&mut self, value: u16) -> &mut Self {
        self.0.update(&value.to_le_bytes());
        self
    }

    pub fn u32(&mut self, value: u32) -> &mut Self {
        self.0.update(&value.to_le_bytes());
        self
    }

    pub fn i64(&mut self, value: i64) -> &mut Self {
        self.0.update(&value.to_le_bytes());
        self
    }

    pub fn opt_u32(&mut self, value: Option<u32>) -> &mut Self {
        match value {
            Some(value) => {
                self.0.update(&[1]);
                self.u32(value)
            }
            None => {
                self.0.update(&[0]);
                self
            }
        }
    }

    pub fn finish(&self) -> u32 {
        self.0.digest() as u32
    }
}

pub struct DestroyArchive<T>(pub T);

impl DavResourceName {
    pub fn parse(service: &str) -> Option<Self> {
        hashify::map!(service.as_bytes(), DavResourceName,
            "card" => DavResourceName::Card,
            "cal" => DavResourceName::Cal,
            "file" => DavResourceName::File,
            "pal" => DavResourceName::Principal,
            "itip" => DavResourceName::Scheduling,
        )
        .copied()
    }

    pub fn base_path(&self) -> &'static str {
        match self {
            DavResourceName::Card => "/dav/card",
            DavResourceName::Cal => "/dav/cal",
            DavResourceName::File => "/dav/file",
            DavResourceName::Principal => "/dav/pal",
            DavResourceName::Scheduling => "/dav/itip",
        }
    }

    pub fn collection_path(&self) -> &'static str {
        match self {
            DavResourceName::Card => "/dav/card/",
            DavResourceName::Cal => "/dav/cal/",
            DavResourceName::File => "/dav/file/",
            DavResourceName::Principal => "/dav/pal/",
            DavResourceName::Scheduling => "/dav/itip/",
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            DavResourceName::Card => "CardDAV",
            DavResourceName::Cal => "CalDAV",
            DavResourceName::File => "WebDAV",
            DavResourceName::Principal => "Principal",
            DavResourceName::Scheduling => "Scheduling",
        }
    }
}

impl From<DavResourceName> for Collection {
    fn from(value: DavResourceName) -> Self {
        match value {
            DavResourceName::Card => Collection::AddressBook,
            DavResourceName::Cal => Collection::Calendar,
            DavResourceName::File => Collection::FileNode,
            DavResourceName::Principal => Collection::Principal,
            DavResourceName::Scheduling => Collection::CalendarEventNotification,
        }
    }
}

impl From<Collection> for DavResourceName {
    fn from(value: Collection) -> Self {
        match value {
            Collection::AddressBook => DavResourceName::Card,
            Collection::Calendar => DavResourceName::Cal,
            Collection::FileNode => DavResourceName::File,
            Collection::Principal => DavResourceName::Principal,
            Collection::CalendarEventNotification => DavResourceName::Scheduling,
            _ => unreachable!(),
        }
    }
}

impl From<SyncCollection> for DavResourceName {
    fn from(value: SyncCollection) -> Self {
        match value {
            SyncCollection::AddressBook => DavResourceName::Card,
            SyncCollection::Calendar => DavResourceName::Cal,
            SyncCollection::FileNode => DavResourceName::File,
            SyncCollection::CalendarEventNotification => DavResourceName::Scheduling,
            _ => unreachable!(),
        }
    }
}

pub trait DavCalendarResource {
    fn calendar_default_tz(&self, calendar_id: u32, account_id: u32) -> Option<Tz>;
}

impl DavCalendarResource for GroupwareResources {
    fn calendar_default_tz(&self, calendar_id: u32, account_id: u32) -> Option<Tz> {
        self.container_resource_by_id(calendar_id)
            .and_then(|c| c.calendar_preferences(account_id).map(|p| p.tz))
    }
}

pub fn strip_mailto_scheme(value: &str) -> &str {
    value
        .split_once(':')
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("mailto"))
        .map_or(value, |(_, address)| address.trim())
}

pub fn decode_mailto_address(value: &str) -> Cow<'_, str> {
    match value.split_once(':') {
        Some((scheme, address)) if scheme.eq_ignore_ascii_case("mailto") => {
            let address = address.trim();
            let address = address.split_once('?').map_or(address, |(to, _)| to);
            percent_decode_str(address).decode_utf8_lossy()
        }
        _ => Cow::Borrowed(value),
    }
}

pub fn is_same_mailbox(calendar_address: &str, email: &str) -> bool {
    let calendar_address = calendar_address.trim();
    calendar_address.eq_ignore_ascii_case(email)
        || (calendar_address.contains('%')
            && percent_decode_str(calendar_address)
                .decode_utf8()
                .is_ok_and(|decoded| decoded.eq_ignore_ascii_case(email)))
}

pub fn extract_addr_spec(value: &str) -> Option<&str> {
    value
        .rsplit_once('<')
        .and_then(|(_, rest)| rest.split_once('>'))
        .map(|(addr, _)| addr.trim())
        .filter(|addr| !addr.is_empty())
}
