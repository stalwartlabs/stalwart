/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Subspace {
    Acl = b'a',
    RegistryIndex = b'b',
    Immutable = b'c',
    Directory = b'd',
    QueueMessage = b'e',
    TaskQueue = b'f',
    RegistryPrimaryKey = b'g',
    ReportOut = b'h',
    Indexes = b'i',
    DeletedItems = b'j',
    BlobLink = b'k',
    Logs = b'l',
    Counter = b'n',
    TelemetrySpan = b'o',
    Property = b'p',
    QueueEvent = b'q',
    ReportIn = b'r',
    Registry = b's',
    Blobs = b't',
    IndexProperty = b'v',
    SpamSamples = b'w',
    TelemetryMetric = b'x',
    SearchTerm = b'z',
    SearchDocument = b'm',
    SearchQueue = b'y',
    System = b'u',
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Shape {
    Value,
    Presence,
    Counter,
}

const _: () = {
    let mut index = 0;
    while index < Subspace::ALL.len() {
        assert!(Subspace::ALL[index].index() == index);
        index += 1;
    }
};

impl Subspace {
    pub const ALL: &'static [Subspace] = &[
        Subspace::Acl,
        Subspace::RegistryIndex,
        Subspace::Immutable,
        Subspace::Directory,
        Subspace::QueueMessage,
        Subspace::TaskQueue,
        Subspace::RegistryPrimaryKey,
        Subspace::ReportOut,
        Subspace::Indexes,
        Subspace::DeletedItems,
        Subspace::BlobLink,
        Subspace::Logs,
        Subspace::Counter,
        Subspace::TelemetrySpan,
        Subspace::Property,
        Subspace::QueueEvent,
        Subspace::ReportIn,
        Subspace::Registry,
        Subspace::Blobs,
        Subspace::IndexProperty,
        Subspace::SpamSamples,
        Subspace::TelemetryMetric,
        Subspace::SearchTerm,
        Subspace::SearchDocument,
        Subspace::SearchQueue,
        Subspace::System,
    ];

    #[inline(always)]
    pub const fn byte(self) -> u8 {
        self as u8
    }

    #[inline(always)]
    pub const fn index(self) -> usize {
        match self {
            Subspace::Acl => 0,
            Subspace::RegistryIndex => 1,
            Subspace::Immutable => 2,
            Subspace::Directory => 3,
            Subspace::QueueMessage => 4,
            Subspace::TaskQueue => 5,
            Subspace::RegistryPrimaryKey => 6,
            Subspace::ReportOut => 7,
            Subspace::Indexes => 8,
            Subspace::DeletedItems => 9,
            Subspace::BlobLink => 10,
            Subspace::Logs => 11,
            Subspace::Counter => 12,
            Subspace::TelemetrySpan => 13,
            Subspace::Property => 14,
            Subspace::QueueEvent => 15,
            Subspace::ReportIn => 16,
            Subspace::Registry => 17,
            Subspace::Blobs => 18,
            Subspace::IndexProperty => 19,
            Subspace::SpamSamples => 20,
            Subspace::TelemetryMetric => 21,
            Subspace::SearchTerm => 22,
            Subspace::SearchDocument => 23,
            Subspace::SearchQueue => 24,
            Subspace::System => 25,
        }
    }

    pub const fn try_from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            b'a' => Subspace::Acl,
            b'b' => Subspace::RegistryIndex,
            b'c' => Subspace::Immutable,
            b'd' => Subspace::Directory,
            b'e' => Subspace::QueueMessage,
            b'f' => Subspace::TaskQueue,
            b'g' => Subspace::RegistryPrimaryKey,
            b'h' => Subspace::ReportOut,
            b'i' => Subspace::Indexes,
            b'j' => Subspace::DeletedItems,
            b'k' => Subspace::BlobLink,
            b'l' => Subspace::Logs,
            b'n' => Subspace::Counter,
            b'o' => Subspace::TelemetrySpan,
            b'p' => Subspace::Property,
            b'q' => Subspace::QueueEvent,
            b'r' => Subspace::ReportIn,
            b's' => Subspace::Registry,
            b't' => Subspace::Blobs,
            b'v' => Subspace::IndexProperty,
            b'w' => Subspace::SpamSamples,
            b'x' => Subspace::TelemetryMetric,
            b'z' => Subspace::SearchTerm,
            b'm' => Subspace::SearchDocument,
            b'y' => Subspace::SearchQueue,
            b'u' => Subspace::System,
            _ => return None,
        })
    }

    pub const fn name(self) -> &'static str {
        match self {
            Subspace::Acl => "a",
            Subspace::RegistryIndex => "b",
            Subspace::Immutable => "c",
            Subspace::Directory => "d",
            Subspace::QueueMessage => "e",
            Subspace::TaskQueue => "f",
            Subspace::RegistryPrimaryKey => "g",
            Subspace::ReportOut => "h",
            Subspace::Indexes => "i",
            Subspace::DeletedItems => "j",
            Subspace::BlobLink => "k",
            Subspace::Logs => "l",
            Subspace::Counter => "n",
            Subspace::TelemetrySpan => "o",
            Subspace::Property => "p",
            Subspace::QueueEvent => "q",
            Subspace::ReportIn => "r",
            Subspace::Registry => "s",
            Subspace::Blobs => "t",
            Subspace::IndexProperty => "v",
            Subspace::SpamSamples => "w",
            Subspace::TelemetryMetric => "x",
            Subspace::SearchTerm => "z",
            Subspace::SearchDocument => "m",
            Subspace::SearchQueue => "y",
            Subspace::System => "u",
        }
    }

    pub const fn shape(self) -> Shape {
        match self {
            Subspace::Indexes | Subspace::RegistryIndex => Shape::Presence,
            Subspace::Counter => Shape::Counter,
            Subspace::Acl
            | Subspace::Immutable
            | Subspace::Directory
            | Subspace::QueueMessage
            | Subspace::TaskQueue
            | Subspace::RegistryPrimaryKey
            | Subspace::ReportOut
            | Subspace::DeletedItems
            | Subspace::BlobLink
            | Subspace::Logs
            | Subspace::TelemetrySpan
            | Subspace::Property
            | Subspace::QueueEvent
            | Subspace::ReportIn
            | Subspace::Registry
            | Subspace::Blobs
            | Subspace::IndexProperty
            | Subspace::SpamSamples
            | Subspace::TelemetryMetric
            | Subspace::SearchTerm
            | Subspace::SearchDocument
            | Subspace::SearchQueue
            | Subspace::System => Shape::Value,
        }
    }

    pub const fn is_internal_fts(self) -> bool {
        matches!(self, Subspace::SearchTerm | Subspace::SearchDocument)
    }
}

impl From<Subspace> for u8 {
    #[inline(always)]
    fn from(subspace: Subspace) -> Self {
        subspace as u8
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/store/src/subspace/tests.rs"]
mod tests;
