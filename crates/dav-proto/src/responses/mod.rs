/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod acl;
mod charset;
mod constant;
mod date;
pub mod error;
mod escape;
pub mod lock;
pub mod mkcol;
pub mod multistatus;
pub mod property;
pub mod propstat;
pub mod schedule;
mod tag;

use crate::schema::{
    Namespaces,
    property::{Comp, ResourceType, SupportedCollation},
    response::{
        CalendarUserAddresses, EmailAddress, Href, List, Location, ResponseDescription, Status,
        SyncToken,
    },
};
pub use constant::Constant;
use escape::{XmlCdataEscape, XmlEscape};
use hyper::StatusCode;
use std::fmt::Write;

pub(crate) trait WriteXml {
    fn write_xml(&self, out: &mut String);

    fn to_document(&self) -> String {
        let mut out = String::with_capacity(DOCUMENT_CAPACITY);
        out.push_str(XML_DECLARATION);
        self.write_xml(&mut out);
        out
    }
}

const XML_DECLARATION: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
const DOCUMENT_CAPACITY: usize = 212;

impl WriteXml for u64 {
    fn write_xml(&self, out: &mut String) {
        out.push_str(itoa::Buffer::new().format(*self));
    }
}

impl WriteXml for u32 {
    fn write_xml(&self, out: &mut String) {
        u64::from(*self).write_xml(out);
    }
}

impl WriteXml for Namespaces {
    fn write_xml(&self, out: &mut String) {
        out.push_str("xmlns:D=\"DAV:\"");
        if self.cal {
            out.push_str(" xmlns:A=\"urn:ietf:params:xml:ns:caldav\"");
        }
        if self.card {
            out.push_str(" xmlns:B=\"urn:ietf:params:xml:ns:carddav\"");
        }
        if self.cs {
            out.push_str(" xmlns:C=\"http://calendarserver.org/ns/\"");
        }
        if self.ical {
            out.push_str(" xmlns:E=\"http://apple.com/ns/ical/\"");
        }
    }
}

struct BorrowedHref<'x>(&'x str);

impl WriteXml for Href {
    fn write_xml(&self, out: &mut String) {
        BorrowedHref(&self.0).write_xml(out);
    }
}

impl WriteXml for BorrowedHref<'_> {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:href>");
        self.0.write_escaped_to(out);
        out.push_str("</D:href>");
    }
}

impl WriteXml for CalendarUserAddresses {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:href preferred=\"1\">");
        self.preferred.0.write_escaped_to(out);
        out.push_str("</D:href>");
        self.others.write_xml(out)
    }
}

impl WriteXml for EmailAddress {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<C:email-address>");
        self.0.write_escaped_to(out);
        out.push_str("</C:email-address>");
    }
}

impl<T: WriteXml> WriteXml for List<T> {
    fn write_xml(&self, out: &mut String) {
        for item in &self.0 {
            item.write_xml(out);
        }
    }
}

impl WriteXml for Status {
    fn write_xml(&self, out: &mut String) {
        out.push_str(match self.0 {
            StatusCode::OK => "<D:status>HTTP/1.1 200 OK</D:status>",
            StatusCode::FORBIDDEN => "<D:status>HTTP/1.1 403 Forbidden</D:status>",
            StatusCode::NOT_FOUND => "<D:status>HTTP/1.1 404 Not Found</D:status>",
            StatusCode::INSUFFICIENT_STORAGE => {
                "<D:status>HTTP/1.1 507 Insufficient Storage</D:status>"
            }
            status => {
                let _ = write!(out, "<D:status>HTTP/1.1 {status}</D:status>");
                return;
            }
        });
    }
}

impl WriteXml for ResponseDescription {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:responsedescription>");
        self.0.write_escaped_to(out);
        out.push_str("</D:responsedescription>");
    }
}

impl WriteXml for Location {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:location>");
        self.0.write_xml(out);
        out.push_str("</D:location>");
    }
}

impl WriteXml for SyncToken {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:sync-token>");
        self.0.write_escaped_to(out);
        out.push_str("</D:sync-token>");
    }
}

impl WriteXml for Comp {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<A:comp name=\"");
        out.push_str(self.0.as_str());
        out.push_str("\"/>");
    }
}

impl WriteXml for ResourceType {
    fn write_xml(&self, out: &mut String) {
        match self {
            ResourceType::Collection => out.push_str("<D:collection/>"),
            ResourceType::Principal => out.push_str("<D:principal/>"),
            ResourceType::AddressBook => out.push_str("<B:addressbook/>"),
            ResourceType::Calendar => out.push_str("<A:calendar/>"),
            ResourceType::ScheduleInbox => out.push_str("<A:schedule-inbox/>"),
            ResourceType::ScheduleOutbox => out.push_str("<A:schedule-outbox/>"),
        }
    }
}

impl WriteXml for SupportedCollation {
    fn write_xml(&self, out: &mut String) {
        let ns = self.namespace.prefix();
        out.push('<');
        out.push_str(ns);
        out.push_str(":supported-collation>");
        out.push_str(self.collation.as_str());
        out.push_str("</");
        out.push_str(ns);
        out.push_str(":supported-collation>");
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/dav-proto/src/responses/tests.rs"]
mod tests;
