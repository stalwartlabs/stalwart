/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{Collation, MatchType, Namespace};
use std::borrow::Cow;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attribute<T: AttributeValue> {
    Caseless(bool),
    XsiType(XsiType),
    AllowPCData(bool),
    Name(T),
    Namespace(Namespace),
    ContentType(String),
    XmlLanguage(String),
    Version(String),
    NoValue(bool),
    TestAllOf(bool),
    MatchType(MatchType),
    NegateCondition(bool),
    Collation(Collation),
    Start(T),
    End(T),
    Unknown { param: String, value: String },
}

pub trait AttributeValue {
    fn from_str(s: &str) -> Option<Self>
    where
        Self: Sized;
}

impl<T: AttributeValue> Attribute<T> {
    pub fn from_param(param: &[u8], value: Cow<'_, str>) -> Option<Attribute<T>> {
        hashify::fnc_map!(param,
            "caseless" => {
                if let Some(b) = YesNo::from_str(value.as_ref()) {
                    return Some(Attribute::Caseless(b));
                }
            },
            "xsi:type" => {
                return Some(Attribute::XsiType(XsiType::from_str(value.as_ref()).unwrap_or(XsiType::Unsupported)));
            },
            "allow-pcdata" => {
                if let Some(b) = YesNo::from_str(value.as_ref()) {
                    return Some(Attribute::AllowPCData(b));
                }
            },
            "novalue" => {
                if let Some(b) = YesNo::from_str(value.as_ref()) {
                    return Some(Attribute::NoValue(b));
                }
            },
            "negate-condition" => {
                if let Some(b) = YesNo::from_str(value.as_ref()) {
                    return Some(Attribute::NegateCondition(b));
                }
            },
            "name" => {
                if let Some(value) = T::from_str(value.as_ref()) {
                    return Some(Attribute::Name(value));
                }
            },
            "namespace" => {
                if let Some(ns) = Namespace::try_parse(value.as_bytes()) {
                    return Some(Attribute::Namespace(ns));
                }
            },
            "content-type" => {
                return Some(Attribute::ContentType(value.into_owned()));
            },
            "version" => {
                return Some(Attribute::Version(value.into_owned()));
            },
            "test" => {
                return Some(Attribute::TestAllOf(value.eq("allof")));
            },
            "match-type" => {
                if let Some(mt) = MatchType::try_parse(value.as_ref()) {
                    return Some(Attribute::MatchType(mt));
                }
            },
            "collation" => {
                if let Some(c) = Collation::try_parse(value.as_ref()) {
                    return Some(Attribute::Collation(c));
                }
            },
            "start" => {
                if let Some(value) = T::from_str(value.as_ref()) {
                    return Some(Attribute::Start(value));
                }
            },
            "end" => {
                if let Some(value) = T::from_str(value.as_ref()) {
                    return Some(Attribute::End(value));
                }
            },
            "xml:lang" => {
                return Some(Attribute::XmlLanguage(value.into_owned()));
            },
            "xmlns" => {
                return None;
            },
            _ => {
                if param.starts_with(b"xmlns:") {
                    return None;
                }
            }
        );

        Some(Attribute::Unknown {
            param: String::from_utf8_lossy(param).into_owned(),
            value: value.into_owned(),
        })
    }
}

impl AttributeValue for String {
    fn from_str(s: &str) -> Option<Self> {
        Some(s.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XsiType {
    String,
    Boolean,
    Decimal,
    Float,
    Double,
    Duration,
    DateTime,
    Time,
    Date,
    GYearMonth,
    GYear,
    GMonthDay,
    GDay,
    GMonth,
    HexBinary,
    Base64Binary,
    AnyUri,
    QName,
    Notation,
    Unsupported,
}

impl XsiType {
    fn from_str(s: &str) -> Option<Self> {
        hashify::fnc_map!(s.as_bytes(),
            "xs:string" => Some(XsiType::String),
            "xs:boolean" => Some(XsiType::Boolean),
            "xs:decimal" => Some(XsiType::Decimal),
            "xs:float" => Some(XsiType::Float),
            "xs:double" => Some(XsiType::Double),
            "xs:duration" => Some(XsiType::Duration),
            "xs:dateTime" => Some(XsiType::DateTime),
            "xs:time" => Some(XsiType::Time),
            "xs:date" => Some(XsiType::Date),
            "xs:gYearMonth" => Some(XsiType::GYearMonth),
            "xs:gYear" => Some(XsiType::GYear),
            "xs:gMonthDay" => Some(XsiType::GMonthDay),
            "xs:gDay" => Some(XsiType::GDay),
            "xs:gMonth" => Some(XsiType::GMonth),
            "xs:hexBinary" => Some(XsiType::HexBinary),
            "xs:base64Binary" => Some(XsiType::Base64Binary),
            "xs:anyURI" => Some(XsiType::AnyUri),
            "xs:QName" => Some(XsiType::QName),
            "xs:NOTATION" => Some(XsiType::Notation),
            _ => None,
        )
    }
}

struct YesNo;

impl YesNo {
    fn from_str(s: &str) -> Option<bool> {
        hashify::map!(s.as_bytes(), bool,
            "yes" => true,
            "no" => false,
        )
        .copied()
    }
}
