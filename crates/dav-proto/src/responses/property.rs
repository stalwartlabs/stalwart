/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    WriteXml, XmlCdataEscape, XmlEscape, date::Rfc3339DateTime, escape::WriteCdata,
    tag::PropertyTag,
};
use crate::schema::{
    Namespace, Namespaces,
    property::{
        ActiveLock, AvailabilityNamespace, CalDavProperty, CardDavProperty, Comp, DavProperty,
        DavValue, LockDiscovery, LockEntry, PrincipalProperty, Privilege, ReportSet, ResourceType,
        SupportedCollation, SupportedLock, WebDavProperty,
    },
    request::DavPropertyValue,
    response::{
        Ace, AclRestrictions, CalendarUserAddresses, EmailAddress, Href, List, PropResponse,
        SupportedPrivilege,
    },
};
use mail_parser::DateTime;
use types::metadata::{EncodedDavValue, XmlName, XmlValue};

impl WriteXml for PropResponse {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:prop ");
        self.namespaces.write_xml(out);
        out.push('>');
        self.properties.write_xml(out);
        out.push_str("</D:prop>");
    }
}

impl WriteXml for DavPropertyValue {
    fn write_xml(&self, out: &mut String) {
        self.property.write_value(&self.value, out);
    }
}

impl WriteXml for DavValue {
    fn write_xml(&self, out: &mut String) {
        match self {
            DavValue::Timestamp(v) => Rfc3339DateTime(*v).write_xml(out),
            DavValue::Rfc1123Date(v) => v.write_xml(out),
            DavValue::Uint64(v) => v.write_xml(out),
            DavValue::ETag(v) => {
                out.push_str("&quot;");
                v.write_xml(out);
                out.push_str("&quot;");
            }
            DavValue::String(v) => v.write_escaped_to(out),
            DavValue::ResourceTypes(v) => v.write_xml(out),
            DavValue::ActiveLocks(v) => v.write_xml(out),
            DavValue::LockEntries(v) => v.write_xml(out),
            DavValue::ReportSets(v) => v.write_xml(out),
            DavValue::CData(v) => v.write_cdata_escaped_to(out),
            DavValue::Components(v) => v.write_xml(out),
            DavValue::Collations(v) => v.write_xml(out),
            DavValue::Href(v) => v.write_xml(out),
            DavValue::CalendarUserAddresses(v) => v.write_xml(out),
            DavValue::EmailAddresses(v) => v.write_xml(out),
            DavValue::PrivilegeSet(v) => v.write_xml(out),
            DavValue::Privileges(v) => v.write_xml(out),
            DavValue::Acl(v) => v.write_xml(out),
            DavValue::AclRestrictions(v) => v.write_xml(out),
            DavValue::Opaque => out.push_str("<A:opaque/>"),
            DavValue::Transparent => out.push_str("<A:transparent/>"),
            DavValue::SupportedAddressData => {
                out.push_str(concat!(
                    "<B:address-data-type content-type=\"text/vcard\" version=\"4.0\"/>",
                    "<B:address-data-type content-type=\"text/vcard\" version=\"3.0\"/>",
                    "<B:address-data-type content-type=\"text/vcard\" version=\"2.1\"/>",
                ));
            }
            DavValue::SupportedCalendarData => {
                out.push_str(concat!(
                    "<A:calendar-data-type content-type=\"text/calendar\" version=\"2.0\"/>",
                    "<A:calendar-data-type content-type=\"text/calendar\" version=\"1.0\"/>",
                ));
            }
            DavValue::Response(v) => v.write_xml(out),
            DavValue::VCard(_)
            | DavValue::ICalendar(_)
            | DavValue::Dead(_)
            | DavValue::DeadEncoded(_)
            | DavValue::Null => {}
        }
    }
}

impl DavValue {
    fn write_dead(&self, name: &XmlName<'_>, out: &mut String) {
        let start = out.len();
        let written = match self {
            DavValue::DeadEncoded(value) => value.view().write_property(name, out).is_ok(),
            DavValue::Dead(value) => value
                .to_encoded()
                .is_ok_and(|value| value.view().write_property(name, out).is_ok()),
            _ => false,
        };
        if !written {
            out.truncate(start);
            let _ = name.write_empty(out);
        }
    }
}

impl DavProperty {
    pub(super) fn write_value(&self, value: &DavValue, out: &mut String) {
        match self.tag() {
            PropertyTag::Live(tag) if matches!(value, DavValue::Null) => out.push_str(tag.empty),
            PropertyTag::Live(tag) => {
                out.push_str(tag.open);
                value.write_xml(out);
                out.push_str(tag.close);
            }
            PropertyTag::Dead(name) => value.write_dead(name, out),
        }
    }

    pub(super) fn write_live(&self, out: &mut String, write: impl FnOnce(&mut String)) {
        match self.tag() {
            PropertyTag::Live(tag) => {
                out.push_str(tag.open);
                write(out);
                out.push_str(tag.close);
            }
            PropertyTag::Dead(name) => {
                let _ = name.write_empty(out);
            }
        }
    }

    pub(super) fn write_cdata(
        &self,
        out: &mut String,
        write: impl FnOnce(&mut String) -> bool,
    ) -> bool {
        match self.tag() {
            PropertyTag::Live(tag) => {
                out.push_str(tag.open);
                let is_written = out.write_cdata_with(write);
                out.push_str(tag.close);
                is_written
            }
            PropertyTag::Dead(name) => {
                let _ = name.write_empty(out);
                true
            }
        }
    }

    pub fn namespace(&self) -> Namespace {
        match self {
            DavProperty::WebDav(WebDavProperty::GetCTag)
            | DavProperty::Principal(PrincipalProperty::EmailAddressSet)
            | DavProperty::CalDav(CalDavProperty::CalendarAvailability(
                AvailabilityNamespace::CalendarServer,
            )) => Namespace::CalendarServer,
            DavProperty::CalDav(CalDavProperty::CalendarColor | CalDavProperty::CalendarOrder) => {
                Namespace::AppleICal
            }
            DavProperty::CardDav(_)
            | DavProperty::Principal(
                PrincipalProperty::AddressbookHomeSet | PrincipalProperty::PrincipalAddress,
            ) => Namespace::CardDav,
            DavProperty::CalDav(_)
            | DavProperty::Principal(
                PrincipalProperty::CalendarHomeSet
                | PrincipalProperty::CalendarUserAddressSet
                | PrincipalProperty::CalendarUserType
                | PrincipalProperty::ScheduleInboxURL
                | PrincipalProperty::ScheduleOutboxURL,
            ) => Namespace::CalDav,
            _ => Namespace::Dav,
        }
    }
}

impl AsRef<str> for DavProperty {
    fn as_ref(&self) -> &str {
        match self.tag() {
            PropertyTag::Live(tag) => tag.name,
            PropertyTag::Dead(name) => name.name(),
        }
    }
}

impl WriteXml for ReportSet {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:supported-report><D:report>");
        match self {
            ReportSet::SyncCollection => out.push_str("<D:sync-collection/>"),
            ReportSet::ExpandProperty => out.push_str("<D:expand-property/>"),
            ReportSet::AddressbookQuery => out.push_str("<B:addressbook-query/>"),
            ReportSet::AddressbookMultiGet => out.push_str("<B:addressbook-multiget/>"),
            ReportSet::CalendarQuery => out.push_str("<A:calendar-query/>"),
            ReportSet::CalendarMultiGet => out.push_str("<A:calendar-multiget/>"),
            ReportSet::FreeBusyQuery => out.push_str("<A:free-busy-query/>"),
            ReportSet::AclPrincipalPropSet => out.push_str("<D:acl-principal-prop-set/>"),
            ReportSet::PrincipalMatch => out.push_str("<D:principal-match/>"),
            ReportSet::PrincipalPropertySearch => out.push_str("<D:principal-property-search/>"),
            ReportSet::PrincipalSearchPropertySet => {
                out.push_str("<D:principal-search-property-set/>")
            }
        }
        out.push_str("</D:report></D:supported-report>");
    }
}

impl WriteXml for DavProperty {
    fn write_xml(&self, out: &mut String) {
        match self.tag() {
            PropertyTag::Live(tag) => out.push_str(tag.empty),
            PropertyTag::Dead(name) => {
                let _ = name.write_empty(out);
            }
        }
    }
}

impl PropResponse {
    pub fn to_xml(&self) -> String {
        self.to_document()
    }

    pub fn new(properties: Vec<DavPropertyValue>) -> Self {
        PropResponse {
            namespaces: Namespaces::default(),
            properties: List(properties),
        }
    }

    pub fn with_namespace(mut self, namespace: Namespace) -> Self {
        self.namespaces.set(namespace);
        self
    }
}

impl From<WebDavProperty> for DavProperty {
    fn from(prop: WebDavProperty) -> Self {
        DavProperty::WebDav(prop)
    }
}

impl From<CardDavProperty> for DavProperty {
    fn from(prop: CardDavProperty) -> Self {
        DavProperty::CardDav(prop)
    }
}

impl From<CalDavProperty> for DavProperty {
    fn from(prop: CalDavProperty) -> Self {
        DavProperty::CalDav(prop)
    }
}

impl From<String> for DavValue {
    fn from(v: String) -> Self {
        DavValue::String(v)
    }
}

impl From<&str> for DavValue {
    fn from(v: &str) -> Self {
        DavValue::String(v.to_string())
    }
}

impl From<u64> for DavValue {
    fn from(v: u64) -> Self {
        DavValue::Uint64(v)
    }
}

impl From<DateTime> for DavValue {
    fn from(v: DateTime) -> Self {
        DavValue::Timestamp(v.to_timestamp())
    }
}

impl From<Vec<ResourceType>> for DavValue {
    fn from(v: Vec<ResourceType>) -> Self {
        DavValue::ResourceTypes(List(v))
    }
}

impl From<Vec<ReportSet>> for DavValue {
    fn from(v: Vec<ReportSet>) -> Self {
        DavValue::ReportSets(List(v))
    }
}

impl From<Vec<Comp>> for DavValue {
    fn from(v: Vec<Comp>) -> Self {
        DavValue::Components(List(v))
    }
}

impl From<Vec<SupportedCollation>> for DavValue {
    fn from(v: Vec<SupportedCollation>) -> Self {
        DavValue::Collations(List(v))
    }
}

impl From<SupportedLock> for DavValue {
    fn from(v: SupportedLock) -> Self {
        DavValue::LockEntries(v.0)
    }
}

impl From<Vec<LockEntry>> for DavValue {
    fn from(v: Vec<LockEntry>) -> Self {
        DavValue::LockEntries(List(v))
    }
}

impl From<Vec<ActiveLock>> for DavValue {
    fn from(v: Vec<ActiveLock>) -> Self {
        DavValue::ActiveLocks(List(v))
    }
}

impl From<LockDiscovery> for DavValue {
    fn from(v: LockDiscovery) -> Self {
        DavValue::ActiveLocks(v.0)
    }
}

impl From<Vec<SupportedPrivilege>> for DavValue {
    fn from(v: Vec<SupportedPrivilege>) -> Self {
        DavValue::PrivilegeSet(List(v))
    }
}

impl From<Vec<Privilege>> for DavValue {
    fn from(v: Vec<Privilege>) -> Self {
        DavValue::Privileges(List(v))
    }
}

impl From<Vec<EmailAddress>> for DavValue {
    fn from(v: Vec<EmailAddress>) -> Self {
        DavValue::EmailAddresses(List(v))
    }
}

impl From<Vec<Href>> for DavValue {
    fn from(v: Vec<Href>) -> Self {
        DavValue::Href(List(v))
    }
}

impl From<CalendarUserAddresses> for DavValue {
    fn from(v: CalendarUserAddresses) -> Self {
        DavValue::CalendarUserAddresses(v)
    }
}

impl From<Vec<Ace>> for DavValue {
    fn from(v: Vec<Ace>) -> Self {
        DavValue::Acl(List(v))
    }
}

impl From<AclRestrictions> for DavValue {
    fn from(v: AclRestrictions) -> Self {
        DavValue::AclRestrictions(v)
    }
}

impl From<EncodedDavValue> for DavValue {
    fn from(v: EncodedDavValue) -> Self {
        DavValue::DeadEncoded(v)
    }
}

impl From<XmlValue<'static>> for DavValue {
    fn from(v: XmlValue<'static>) -> Self {
        DavValue::Dead(Box::new(v))
    }
}

impl DavPropertyValue {
    pub fn new(property: impl Into<DavProperty>, value: impl Into<DavValue>) -> Self {
        DavPropertyValue {
            property: property.into(),
            value: value.into(),
        }
    }

    pub fn empty(property: impl Into<DavProperty>) -> Self {
        DavPropertyValue {
            property: property.into(),
            value: DavValue::Null,
        }
    }
}
