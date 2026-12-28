/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
#[repr(u8)]
pub enum Namespace {
    Dav,
    CalDav,
    CardDav,
    CalendarServer,
    AppleICal,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct Namespaces {
    pub(crate) cal: bool,
    pub(crate) card: bool,
    pub(crate) cs: bool,
    pub(crate) ical: bool,
}

impl Namespaces {
    pub fn merge(&mut self, other: Namespaces) {
        self.cal |= other.cal;
        self.card |= other.card;
        self.cs |= other.cs;
        self.ical |= other.ical;
    }

    pub fn set(&mut self, ns: Namespace) {
        match ns {
            Namespace::CalDav => self.cal = true,
            Namespace::CardDav => self.card = true,
            Namespace::CalendarServer => self.cs = true,
            Namespace::AppleICal => self.ical = true,
            Namespace::Dav => {}
        }
    }
}

impl Namespace {
    pub fn try_parse(value: &[u8]) -> Option<Self> {
        Namespace::try_parse_uri(value).map(|(namespace, _)| *namespace)
    }

    pub fn try_parse_uri(value: &[u8]) -> Option<&'static (Namespace, &'static str)> {
        hashify::map!(value, (Namespace, &'static str),
            "DAV:" => (Namespace::Dav, "DAV:"),
            "urn:ietf:params:xml:ns:caldav" => (Namespace::CalDav, "urn:ietf:params:xml:ns:caldav"),
            "urn:ietf:params:xml:ns:carddav" => (Namespace::CardDav, "urn:ietf:params:xml:ns:carddav"),
            "http://calendarserver.org/ns/" => (Namespace::CalendarServer, "http://calendarserver.org/ns/"),
            "http://calendarserver.org/ns" => (Namespace::CalendarServer, "http://calendarserver.org/ns"),
            "http://apple.com/ns/ical/" => (Namespace::AppleICal, "http://apple.com/ns/ical/")
        )
    }

    pub fn prefix(&self) -> &str {
        match self {
            Namespace::Dav => "D",
            Namespace::CalDav => "A",
            Namespace::CardDav => "B",
            Namespace::CalendarServer => "C",
            Namespace::AppleICal => "E",
        }
    }

    pub fn namespace(&self) -> &'static str {
        match self {
            Namespace::Dav => "DAV:",
            Namespace::CalDav => "urn:ietf:params:xml:ns:caldav",
            Namespace::CardDav => "urn:ietf:params:xml:ns:carddav",
            Namespace::CalendarServer => "http://calendarserver.org/ns/",
            Namespace::AppleICal => "http://apple.com/ns/ical/",
        }
    }
}

impl AsRef<str> for Namespace {
    fn as_ref(&self) -> &str {
        self.namespace()
    }
}
